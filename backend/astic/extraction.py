from __future__ import annotations

import html
import re
from dataclasses import dataclass


CVE_PATTERN = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
MITRE_PATTERN = re.compile(r"\bT1\d{3}(?:\.\d{3})?\b")
HTML_TAG_PATTERN = re.compile(r"<[^>]+>")
WHITESPACE_PATTERN = re.compile(r"\s+")

# Ordered from most specific tactical attack vector to broader categories.
ATTACK_VECTOR_RULES: list[tuple[str, tuple[str, ...]]] = [
    (
        "Edge / VPN Appliance Exploit",
        (
            "vpn", "firewall", "fortios", "fortigate", "fortimanager", "pan-os", "globalprotect",
            "ivanti", "connect secure", "pulse secure", "citrix netscaler", "netscaler", "cisco asa",
            "cisco ios xe", "sonicwall", "palo alto", "edge device", "ssl vpn", "gateway appliance",
            "juniper", "check point", "f5 big-ip", "big-ip",
        ),
    ),
    (
        "Supply Chain Compromise",
        (
            "supply chain", "typosquat", "malicious package", "npm package", "pypi package",
            "dependency confusion", "compromised package", "backdoored library", "github actions",
            "ci/cd", "sbom", "package registry", "maintainer account", "xz utils", "open-source package",
        ),
    ),
    (
        "Authentication Bypass",
        (
            "authentication bypass", "auth bypass", "unauthenticated access", "bypass authentication",
            "missing authentication", "improper authentication", "session hijack", "mfa bypass",
            "token forgery", "jwt bypass", "default credentials", "hardcoded credentials",
        ),
    ),
    (
        "Remote Code Execution",
        (
            "remote code execution", " rce", "rce ", "(rce)", "arbitrary code execution",
            "code execution", "os command injection", "command injection", "execute arbitrary code",
            "pre-auth rce", "unauthenticated rce", "remote execution",
        ),
    ),
    (
        "Ransomware & Extortion",
        (
            "ransomware", "extortion", "data leak site", "encryptor", "double extortion",
            "lockbit", "ransomhub", "akira", "black basta", "cl0p", "play ransomware",
            "medusa ransomware", "qilin", "bianlian", "dragonforce",
        ),
    ),
    (
        "Privilege Escalation",
        (
            "privilege escalation", "elevation of privilege", "local privilege", "eop ", " lpe",
            "root privileges", "system privileges", "sandbox escape", "container escape",
            "kernel exploit", "uac bypass",
        ),
    ),
    (
        "SQL / Command Injection",
        (
            "sql injection", "sqli", "command injection", "ldap injection", "template injection",
            "ssti", "code injection", "expression language injection", "ognl injection",
        ),
    ),
    (
        "Deserialization",
        (
            "deserialization", "unsafe deserialization", "insecure deserialization",
            "pickle", "ysoserial", "viewstate",
        ),
    ),
    (
        "Path Traversal & File Disclosure",
        (
            "path traversal", "directory traversal", "arbitrary file read", "arbitrary file write",
            "arbitrary file upload", "local file inclusion", "lfi", "zip slip",
        ),
    ),
    (
        "SSRF & Request Forgery",
        (
            "ssrf", "server-side request forgery", "csrf", "cross-site request forgery",
            "request smuggling", "http smuggling",
        ),
    ),
    (
        "Phishing & Identity / AiTM",
        (
            "phishing", "adversary-in-the-middle", "aitm", "credential harvesting", "oauth phishing",
            "device code", "clickfix", "social engineering", "spearphishing", "business email compromise",
            "vishing", "sim swap", "help desk",
        ),
    ),
    (
        "Cloud & IAM Abuse",
        (
            "aws iam", "azure ad", "entra id", "cloud misconfiguration", "s3 bucket", "kubernetes",
            "k8s", "container", "metadata service", "imds", "okta", "snowflake", "saas compromise",
            "tenant takeover",
        ),
    ),
    (
        "Memory Corruption",
        (
            "buffer overflow", "heap overflow", "stack overflow", "use-after-free", "uaf",
            "out-of-bounds", "memory corruption", "type confusion", "integer overflow",
        ),
    ),
    (
        "Detection Rules & Signatures",
        (
            "sigma rule", "sigmahq", "elastic detection", "detection rule", "yara rule",
            "yara-forge", "signature-base", "nuclei template", "snort rule", "suricata",
            "hunting query", "kql", "cql", "siem rule",
        ),
    ),
    (
        "RMM Tool Abuse",
        (
            "rmm tool", "lolrmm", "anydesk", "screenconnect", "connectwise control",
            "atera", "splashtop", "rustdesk", "meshagent", "tactical rmm", "simplehelp",
            "superops", "netbird", "remote monitoring and management",
        ),
    ),
    (
        "BYOVD & LOLBins Abuse",
        (
            "byovd", "bring your own vulnerable driver", "loldrivers", "vulnerable driver",
            "kernel driver abuse", "edr killer", "edr bypass", "lolbin", "lolbins", "lolbas",
            "living off the land", "lotl", "mshta", "rundll32", "regsvr32", "certutil", "bitsadmin",
        ),
    ),
    (
        "C2 & Malware Tradecraft",
        (
            "infostealer", "stealer", "loader", "backdoor", "trojan", "botnet", "rat ",
            "command and control", "c2 ", "rootkit", "implant", "webshell",
            "initial access broker", "iab ", "stealer log",
        ),
    ),
    (
        "Cross-Site Scripting (XSS)",
        ("cross-site scripting", "xss", "stored xss", "reflected xss", "dom xss"),
    ),
]

VENDOR_KEYWORDS: dict[str, tuple[str, ...]] = {
    "Microsoft": (
        "microsoft", "windows", "exchange server", "sharepoint", "active directory",
        "entra", "azure", "office 365", "msrc", "patch tuesday", "asp.net", "http.sys", " iis", "iis ",
    ),
    "Cisco": ("cisco", "ios xe", "cisco asa", "cisco ftd", "webex"),
    "Fortinet": ("fortinet", "fortios", "fortigate", "fortimanager", "fortianalyzer", "fortiweb"),
    "Palo Alto Networks": ("palo alto", "pan-os", "globalprotect", "expedition", "cortex"),
    "Ivanti": ("ivanti", "connect secure", "policy secure", "epmm", "avalanche"),
    "Citrix": ("citrix", "netscaler", "xenmobile"),
    "VMware / Broadcom": ("vmware", "vcenter", "esxi", "broadcom", "aria"),
    "Apple": ("apple", "macos", "apple ios", "iphone", "ipados", "safari", "webkit", "xcode"),
    "Google": ("google chrome", "chromium", "android", "gcp", "google cloud"),
    "Linux / OpenSSH": ("linux kernel", "openssh", "ubuntu", "red hat", "rhel", "debian", "glibc", "sudo"),
    "Apache": ("apache", "struts", "tomcat", "http server", "ofbiz", "activemq", "solr", "hugegraph"),
    "Atlassian": ("atlassian", "confluence", "jira", "bitbucket"),
    "GitHub": ("github", "github actions", "dependabot"),
    "GitLab": ("gitlab",),
    "Oracle": ("oracle", "weblogic", "mysql", "java se"),
    "SAP": ("sap netweaver", "sap ", "sap security"),
    "Juniper": ("juniper", "junos"),
    "SonicWall": ("sonicwall", "sonicos"),
    "Check Point": ("check point", "checkpoint"),
    "F5": ("f5 big-ip", "big-ip", "nginx"),
    "Kubernetes": ("kubernetes", "k8s", "ingress-nginx", "docker"),
    "npm / PyPI / OSS": ("npm", "pypi", "rubygems", "maven", "cargo", "nuget", "wordpress", "drupal"),
    "Cloudflare": ("cloudflare",),
    "Okta": ("okta",),
    "Progress": ("progress", "moveit", "whatsup gold"),
}

# Research publisher attribution phrases stripped before matching affected product vendors
PUBLISHER_ATTRIBUTION_RE = re.compile(
    r"\b("
    r"cisco\s+talos(?:\s+intelligence(?:\s+group)?)?|"
    r"talos\s+intelligence|"
    r"palo\s+alto\s+networks(?:'s)?\s+unit\s*42|"
    r"unit\s*42|"
    r"google\s+threat\s+intelligence(?:\s+group)?|"
    r"google\s+cloud\s+blog|"
    r"microsoft\s+threat\s+intelligence|"
    r"github\s+security\s+(?:lab|blog)|"
    r"check\s+point\s+research|"
    r"fortiguard\s+labs"
    r")\b",
    re.IGNORECASE,
)

# Explicit naming patterns for branded/named vulnerabilities (e.g. "dubbed NemesIIS", "NemesIIS flaw")
EXPLICIT_VULN_NAME_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"\b(?:dubbed|named|codenamed|nicknamed|called|tracked\s+as|known\s+as)\s+"
        r"[\"'“‘]?([A-Z][A-Za-z0-9_-]{3,28})[\"'”’]?"
    ),
    re.compile(
        r"^[\"'“‘]?([A-Z][A-Za-z0-9_-]{3,26})[\"'”’]?\s*(?::|—|–|-|\()\s*"
        r"(?:CVE-\d{4}-\d{4,7}|critical|high|zero-day|0-day|remote|pre-auth|unauthenticated|microsoft|windows|iis|asp\.net|linux|cisco|fortinet|ivanti|apache|flaw|bug|vulnerability|rce|exploit)",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b([A-Z][A-Za-z0-9]*[a-z][A-Z][A-Za-z0-9]*)\b"
    ),
)

# Common product, vendor, publisher, and tech CamelCase words that are NOT vulnerability codenames
NON_VULN_CAMELCASE: set[str] = {
    "github", "gitlab", "javascript", "typescript", "powershell", "postgresql", "mysql", "mongodb",
    "wordpress", "sharepoint", "onedrive", "outlook", "exchange", "activedirectory", "windowsserver",
    "fortios", "fortigate", "fortimanager", "fortianalyzer", "fortiweb", "fortiguard", "netscaler",
    "openssh", "openssl", "openvpn", "weblogic", "websphere", "vmware", "vcenter", "virtualbox",
    "macos", "ipados", "iphone", "ipad", "xcode", "webkit", "cloudflare", "crowdstrike", "logscale",
    "splashtop", "anydesk", "screenconnect", "connectwise", "simplehelp", "teamviewer", "rustdesk",
    "meshagent", "superops", "netbird", "bleepingcomputer", "thehackernews", "cybersecurity",
    "malwarebazaar", "threatfox", "urlhaus", "loldrivers", "lolrmm", "lolbins", "lolbas", "sigmahq",
    "projectdiscovery", "nuclei", "ransomhub", "lockbit", "blackbasta", "blackcat", "alphv",
    "playransomware", "qakbot", "lumma", "redline", "infostealer", "keylogger", "ransomware",
    "backdoor", "webshell", "rootkit", "botnet", "trojan", "phishing", "spearphishing", "vishing",
    "clickfix", "servicenow", "salesforce", "snowflake", "okta", "entraid", "azuread", "bitlocker",
    "defender", "sentinelone", "paloalto", "sonicwall", "checkpoint", "juniper", "atlassian",
    "bitbucket", "confluence", "moveit", "whatsup", "whatsupgold", "devsecops", "appsec", "infosec",
    "youtube", "linkedin", "whatsapp", "telegram", "discord", "chromeos", "graphapi", "oauth",
    "openid", "pkcs", "jwt", "http", "https", "html", "xml", "json", "yaml", "sqlite", "fastcgi",
    "aspnet", "dotnet", "winrm", "wmic", "ntlm", "kerberos", "ldap", "ldaps", "smb", "rdp", "ssh",
    "cve", "cisa", "ncsc", "jpcert", "msrc", "psirt", "nsg", "adfs", "iis", "api", "sdk", "cli",
    "security", "advisory", "bulletin", "update", "patch", "release", "alert", "critical", "urgent",
    "active", "campaign", "threat", "actor", "group", "report", "analysis", "tracking", "detected",
    "observed", "remote", "local", "privilege", "escalation", "bypass", "execution", "injection",
    "vulnerability", "vulnerabilities", "exploit", "exploitation", "zero", "day", "microsoft",
    "cisco", "talos", "mandiant", "huntress", "google", "apple", "oracle", "apache", "ivanti",
    "citrix", "fortinet", "adobe", "nvidia", "intel", "qualcomm", "samsung", "huawei", "sophos",
    "barracuda", "mikrotik", "ubiquiti", "synology", "qnap", "zimbra", "vmware", "broadcom",
}

THREAT_ACTOR_KEYWORDS: dict[str, tuple[str, ...]] = {
    "Volt Typhoon": ("volt typhoon",),
    "Salt Typhoon": ("salt typhoon",),
    "Midnight Blizzard (APT29)": ("midnight blizzard", "apt29", "cozy bear", "nobelium"),
    "Fancy Bear (APT28)": ("apt28", "fancy bear", "forest blizzard", "sofacy"),
    "Sandworm": ("sandworm", "seashell blizzard", "voodoo bear"),
    "Lazarus Group": ("lazarus", "diamond sleet", "tradertraitor", "kimsuky", "andariel"),
    "APT41": ("apt41", "brass typhoon", "wicked panda"),
    "Scattered Spider": ("scattered spider", "octo tempest", "unc3944"),
    "LockBit": ("lockbit",),
    "RansomHub": ("ransomhub",),
    "Cl0p": ("cl0p", "clop"),
    "Akira": ("akira ransomware", "akira group"),
    "Black Basta": ("black basta",),
    "Play Ransomware": ("play ransomware",),
    "FIN7": ("fin7", "carbanak"),
    "Lumma Stealer": ("lumma stealer", "lummac2", "lumma"),
    "QakBot": ("qakbot", "qbot"),
    "Cobalt Strike": ("cobalt strike",),
    "Mirai": ("mirai",),
    "UNC5537": ("unc5537",),
    "Silk Typhoon": ("silk typhoon", "hafnium"),
}

ACTIVE_EXPLOIT_PHRASES: tuple[str, ...] = (
    "actively exploited",
    "active exploitation",
    "exploited in the wild",
    "in-the-wild exploitation",
    "zero-day",
    "0-day",
    "known exploited",
    "mass exploitation",
    "under active attack",
    "weaponized",
    "exploited by threat actors",
    "cisa kev",
    "added to kev",
)

POC_EXPLOIT_PHRASES: tuple[str, ...] = (
    "proof-of-concept",
    "proof of concept",
    "poc exploit",
    "poc available",
    "poc released",
    "exploit code",
    "public exploit",
    "metasploit module",
    "nuclei template",
    "github poc",
    "working exploit",
)


@dataclass
class ExtractedEntities:
    cves: list[str]
    mitre_techniques: list[str]
    attack_vectors: list[str]
    threat_actors: list[str]
    vendors: list[str]
    exploit_signals: list[str]
    malware_families: list[str] | None = None

    def __post_init__(self) -> None:
        if self.malware_families is None:
            self.malware_families = []


def clean_html(text: str | None) -> str:
    if not text:
        return ""
    stripped = HTML_TAG_PATTERN.sub(" ", text)
    unescaped = html.unescape(stripped)
    return WHITESPACE_PATTERN.sub(" ", unescaped).strip()


def extract_named_vulnerabilities(title: str, summary: str = "") -> list[str]:
    """Extract branded/named vulnerability codenames (e.g. NemesIIS, RegreSSHion, ProxyNotShell)."""
    found: list[str] = []
    seen_lower: set[str] = set()

    def _maybe_add(candidate: str) -> None:
        cleaned = candidate.strip(" \"'“”‘’()[]{}:;,.")
        low = cleaned.lower()
        if len(cleaned) < 4 or len(cleaned) > 28:
            return
        if low in NON_VULN_CAMELCASE or low in seen_lower:
            return
        if low.startswith(("cve-", "cwe-", "ghsa-", "zdi-", "vu#", "cert-", "http")):
            return
        # Exclude vendor advisory IDs (e.g. FG-IR-26-041, PAN-SA-2026-0018, MSRC-2026-01, CISCO-SA-...)
        if re.match(r"^[A-Z]{2,8}(?:-[A-Z0-9]{1,6})*-\d{2,6}$", cleaned):
            return
        if cleaned.isdigit() or re.match(r"^v?\d+(?:\.\d+)+$", low):
            return
        # Exclude known threat actors so actor names aren't mislabeled as vuln codenames
        if any(low == a.lower() or low in kws for a, kws in THREAT_ACTOR_KEYWORDS.items()):
            return
        seen_lower.add(low)
        found.append(cleaned)

    text_sources = [title.strip(), summary.strip()]
    # Pass 1: Explicit naming phrases in title or summary
    for src in text_sources:
        if not src:
            continue
        for pat in EXPLICIT_VULN_NAME_PATTERNS[:2]:
            for m in pat.finditer(src):
                _maybe_add(m.group(1))

    # Pass 2: Distinctive mixed-case / CamelCase codename in the title (e.g. NemesIIS, IIS2Bleed, RegreSSHion, Log4Shell)
    if title.strip():
        for m in EXPLICIT_VULN_NAME_PATTERNS[2].finditer(title):
            _maybe_add(m.group(1))
        for m in re.finditer(r"\b([A-Za-z]{2,}[0-9][A-Z][A-Za-z]+)\b", title):
            _maybe_add(m.group(1))

    return found[:3]


def cve_year(cve_id: str) -> int | None:
    """Return the 4-digit integer year from a CVE identifier (e.g. CVE-2022-0342 -> 2022)."""
    m = re.match(r"^CVE-(\d{4})-\d{4,7}$", cve_id.strip(), re.IGNORECASE)
    return int(m.group(1)) if m else None


def sort_cves_newest_first(cves: list[str] | set[str]) -> list[str]:
    """Deduplicate and sort CVEs newest-year-first so current CVEs appear ahead of older ones."""
    unique = {c.upper() for c in cves if c}

    def _key(cid: str) -> tuple[int, int, str]:
        m = re.match(r"^CVE-(\d{4})-(\d+)$", cid)
        if m:
            return (-int(m.group(1)), -int(m.group(2)), cid)
        return (0, 0, cid)

    return sorted(unique, key=_key)


def filter_stale_cves(
    cves: list[str] | set[str],
    *,
    title: str = "",
    url: str = "",
    reference_year: int | None = None,
    max_year_gap: int = 1,
    max_age_years: int = 2,
) -> list[str]:
    """Filter out stale/historical background CVEs when an article focuses on newer vulnerabilities.

    Preserves standalone alerts whose sole subject is an older newly-exploited CVE (e.g. a single
    CISA KEV addition for CVE-2022-0342), while stripping older historical CVEs whenever a newer
    CVE is present in the title/URL or the article spans multiple CVE eras.
    """
    ordered = sort_cves_newest_first(cves)
    if len(ordered) <= 1:
        return ordered

    years_by_cve = {cid: cve_year(cid) for cid in ordered}
    valid_years = [y for y in years_by_cve.values() if y is not None]
    if not valid_years:
        return ordered

    from datetime import datetime, timezone

    ref_yr = reference_year if reference_year is not None else datetime.now(timezone.utc).year

    # 1. If the headline or URL explicitly names CVE(s), anchor on the newest headline CVE year
    #    so older background CVEs cited in the body/summary are not pulled into the cluster.
    headline_cves = {m.upper() for m in CVE_PATTERN.findall(f"{title} {url}")}
    headline_years = [y for cid in headline_cves if (y := cve_year(cid)) is not None]
    if headline_years:
        anchor_year = max(headline_years)
        min_allowed = anchor_year - max(0, max_year_gap)
        filtered = [
            cid for cid in ordered
            if (years_by_cve[cid] is None or years_by_cve[cid] >= min_allowed or cid in headline_cves)
        ]
        # If headline itself has only recent CVEs, also drop any headline CVE older than anchor - gap
        # unless headline explicitly lists multiple eras (unlikely); always ensure >=1 CVE remains.
        if filtered:
            return filtered

    # 2. Multi-CVE articles spanning multiple eras (e.g. 2022..2026) that include recent CVEs:
    #    drop stale CVEs outside the recency & year-gap cutoff so old vulns don't pollute new clusters.
    newest_year = max(valid_years)
    oldest_year = min(valid_years)
    if (newest_year - oldest_year) > max(0, max_year_gap) and newest_year >= (ref_yr - max(0, max_age_years)):
        min_allowed = max(newest_year - max(0, max_year_gap), ref_yr - max(0, max_age_years))
        filtered = [cid for cid in ordered if (years_by_cve[cid] is None or years_by_cve[cid] >= min_allowed)]
        if filtered:
            return filtered

    return ordered


def extract_entities(
    title: str,
    summary: str = "",
    url: str = "",
    source_category: str = "news",
    *,
    reference_year: int | None = None,
    max_cve_year_gap: int = 1,
    max_cve_age_years: int = 2,
) -> ExtractedEntities:
    combined = f"{title} {summary} {url}"
    lower = f" {combined.lower()} "

    # CVEs — drop stale historical background CVEs when newer CVEs are present, newest-first
    raw_cves = {m.upper() for m in CVE_PATTERN.findall(combined)}
    cves = filter_stale_cves(
        raw_cves,
        title=title,
        url=url,
        reference_year=reference_year,
        max_year_gap=max_cve_year_gap,
        max_age_years=max_cve_age_years,
    )

    # Attack vectors (use title + summary so feed host URLs don't skew vectors)
    text_only = f" {title} {summary} ".lower()
    vectors: list[str] = []
    for label, keywords in ATTACK_VECTOR_RULES:
        if any(kw in text_only for kw in keywords):
            vectors.append(label)

    # Category-informed fallback when no fine-grained attack vector phrase matched
    if not vectors:
        fallback_map = {
            "detection_content": "Detection Rules & Signatures",
            "supply_chain": "Supply Chain Compromise",
            "adversary_campaign": "C2 & Malware Tradecraft",
            "tradecraft": "C2 & Malware Tradecraft",
            "gov_bulletin": "Vulnerability Advisory",
            "vendor_advisory": "Vulnerability Advisory",
            "cve_kev": "Vulnerability Advisory",
            "news": "General Threat Intelligence",
        }
        vectors.append(fallback_map.get(source_category, "General Threat Intelligence"))

    # MITRE ATT&CK techniques (explicit T1xxx IDs + high-confidence behavioral inference)
    from .mitre_attack import infer_mitre_techniques

    explicit_mitre, inferred_mitre = infer_mitre_techniques(title, summary, vectors, max_inferred=4)
    mitre = list(dict.fromkeys([*explicit_mitre, *inferred_mitre]))

    # Vendors — match title + summary ONLY (never URL) and strip publisher attribution
    vendor_text = f" {PUBLISHER_ATTRIBUTION_RE.sub(' ', f'{title} {summary}').lower()} "
    vendors: list[str] = []
    for vendor, keywords in VENDOR_KEYWORDS.items():
        if any(kw in vendor_text for kw in keywords):
            vendors.append(vendor)

    # Threat actors / malware families
    actors: list[str] = []
    for actor, keywords in THREAT_ACTOR_KEYWORDS.items():
        if any(kw in text_only for kw in keywords):
            actors.append(actor)

    from .malware_families import match_malware_families

    malware_families = match_malware_families(f"{title} {summary}", max_matches=8)

    # Exploit maturity signals (guarded against common negations like "no public exploitation")
    negation_prefixes = ("no ", "not ", "without ", "no known ", "no evidence of ", "no reports of ")

    def _has_positive_phrase(phrases: tuple[str, ...]) -> bool:
        for phrase in phrases:
            start = 0
            while True:
                idx = text_only.find(phrase, start)
                if idx == -1:
                    break
                prefix = text_only[max(0, idx - 18) : idx]
                if not any(prefix.endswith(neg) for neg in negation_prefixes):
                    return True
                start = idx + len(phrase)
        return False

    signals: list[str] = []
    if _has_positive_phrase(ACTIVE_EXPLOIT_PHRASES):
        signals.append("active_exploitation")
    if _has_positive_phrase(POC_EXPLOIT_PHRASES):
        signals.append("poc_available")
    if "ransomware" in text_only:
        signals.append("ransomware_linked")

    return ExtractedEntities(
        cves=cves,
        mitre_techniques=mitre,
        attack_vectors=vectors[:4],
        threat_actors=actors[:5],
        vendors=vendors[:5],
        exploit_signals=signals,
        malware_families=malware_families,
    )

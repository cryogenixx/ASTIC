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
    "Microsoft": ("microsoft", "windows", "exchange server", "sharepoint", "active directory", "entra", "azure", "office 365", "msrc", "patch tuesday"),
    "Cisco": ("cisco", "ios xe", "cisco asa", "ftd", "webex", "talos"),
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


def clean_html(text: str | None) -> str:
    if not text:
        return ""
    stripped = HTML_TAG_PATTERN.sub(" ", text)
    unescaped = html.unescape(stripped)
    return WHITESPACE_PATTERN.sub(" ", unescaped).strip()


def extract_entities(
    title: str,
    summary: str = "",
    url: str = "",
    source_category: str = "news",
) -> ExtractedEntities:
    combined = f"{title} {summary} {url}"
    lower = f" {combined.lower()} "

    # CVEs
    cves = sorted({m.upper() for m in CVE_PATTERN.findall(combined)})

    # MITRE ATT&CK techniques
    mitre = sorted({m.upper() for m in MITRE_PATTERN.findall(combined)})

    # Attack vectors
    vectors: list[str] = []
    for label, keywords in ATTACK_VECTOR_RULES:
        if any(kw in lower for kw in keywords):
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

    # Vendors
    vendors: list[str] = []
    for vendor, keywords in VENDOR_KEYWORDS.items():
        if any(kw in lower for kw in keywords):
            vendors.append(vendor)

    # Threat actors / malware families
    actors: list[str] = []
    for actor, keywords in THREAT_ACTOR_KEYWORDS.items():
        if any(kw in lower for kw in keywords):
            actors.append(actor)

    # Exploit maturity signals (guarded against common negations like "no public exploitation")
    negation_prefixes = ("no ", "not ", "without ", "no known ", "no evidence of ", "no reports of ")

    def _has_positive_phrase(phrases: tuple[str, ...]) -> bool:
        for phrase in phrases:
            start = 0
            while True:
                idx = lower.find(phrase, start)
                if idx == -1:
                    break
                prefix = lower[max(0, idx - 18) : idx]
                if not any(prefix.endswith(neg) for neg in negation_prefixes):
                    return True
                start = idx + len(phrase)
        return False

    signals: list[str] = []
    if _has_positive_phrase(ACTIVE_EXPLOIT_PHRASES):
        signals.append("active_exploitation")
    if _has_positive_phrase(POC_EXPLOIT_PHRASES):
        signals.append("poc_available")
    if "ransomware" in lower:
        signals.append("ransomware_linked")

    return ExtractedEntities(
        cves=cves,
        mitre_techniques=mitre,
        attack_vectors=vectors[:4],
        threat_actors=actors[:5],
        vendors=vendors[:5],
        exploit_signals=signals,
    )

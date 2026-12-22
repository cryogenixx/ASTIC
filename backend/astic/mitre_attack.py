from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Iterable


@dataclass(frozen=True)
class MitreTechniqueDef:
    technique_id: str
    name: str
    tactics: tuple[str, ...]
    keywords: tuple[str, ...] = ()

    @property
    def url(self) -> str:
        path = self.technique_id.replace(".", "/")
        return f"https://attack.mitre.org/techniques/{path}/"


# Curated Enterprise MITRE ATT&CK reference & behavioral inference catalog
MITRE_CATALOG: dict[str, MitreTechniqueDef] = {
    # Initial Access
    "T1190": MitreTechniqueDef(
        "T1190",
        "Exploit Public-Facing Application",
        ("Initial Access",),
        (
            "pre-auth rce", "unauthenticated rce", "unauthenticated remote code execution",
            "remote code execution", "sql injection", "sqli", "path traversal", "directory traversal",
            "unsafe deserialization", "insecure deserialization", "ssrf", "server-side request forgery",
            "command injection", "os command injection", "code injection", "authentication bypass",
            "improper authentication", "internet-facing", "exposed web", "iis", "asp.net", "fortiweb",
            "vcenter", "sharepoint", "exchange server", "confluence", "gitlab", "apache", "nginx",
        ),
    ),
    "T1133": MitreTechniqueDef(
        "T1133",
        "External Remote Services",
        ("Initial Access", "Persistence"),
        (
            "ssl-vpn", "ssl vpn", "vpn appliance", "fortios", "fortigate", "ivanti connect secure",
            "pulse secure", "citrix netscaler", "netscaler", "globalprotect", "pan-os", "cisco asa",
            "cisco ios xe", "sonicwall", "zyxel", "juniper", "edge appliance", "gateway appliance",
            "firewall", "exposed rdp",
        ),
    ),
    "T1195.002": MitreTechniqueDef(
        "T1195.002",
        "Compromise Software Supply Chain",
        ("Initial Access",),
        (
            "supply chain", "malicious package", "typosquat", "dependency confusion", "npm package",
            "pypi", "crates.io", "rubygems", "backdoored library", "compromised package",
            "postinstall", "post-install", "skills.sh", "malicious skill", "poisoned model",
            "huggingface", "ci/cd", "github actions", "maintainer account", "poisoned package",
        ),
    ),
    "T1566": MitreTechniqueDef(
        "T1566",
        "Phishing",
        ("Initial Access",),
        ("phishing", "spearphishing", "spear-phishing", "lure", "malicious email", "beckon email", "bec"),
    ),
    "T1566.002": MitreTechniqueDef(
        "T1566.002",
        "Spearphishing Link",
        ("Initial Access",),
        ("phishing link", "phishing url", "credential harvesting", "aitm", "adversary-in-the-middle", "openphish"),
    ),
    "T1566.004": MitreTechniqueDef(
        "T1566.004",
        "Spearphishing Voice",
        ("Initial Access",),
        ("vishing", "help desk", "social engineering call", "voice phishing", "sim swap"),
    ),
    "T1078": MitreTechniqueDef(
        "T1078",
        "Valid Accounts",
        ("Initial Access", "Persistence", "Privilege Escalation", "Defense Evasion"),
        (
            "valid accounts", "stolen credentials", "compromised credentials", "default credentials",
            "hardcoded credentials", "initial access broker", "account takeover", "tenant takeover",
            "mfa reset", "mfa bypass", "okta", "entra id",
        ),
    ),
    "T1078.004": MitreTechniqueDef(
        "T1078.004",
        "Cloud Accounts",
        ("Initial Access", "Persistence", "Privilege Escalation", "Defense Evasion"),
        ("aws iam", "azure ad", "entra id", "cloud iam", "saas compromise", "tenant takeover", "gcp iam", "okta"),
    ),
    # Execution
    "T1059": MitreTechniqueDef(
        "T1059",
        "Command and Scripting Interpreter",
        ("Execution",),
        ("command injection", "os command injection", "shell command", "arbitrary command", "script execution"),
    ),
    "T1059.001": MitreTechniqueDef(
        "T1059.001",
        "PowerShell",
        ("Execution",),
        ("powershell", "clickfix", "win+r", "runmru", "encodedcommand", "iex ", "invoke-expression"),
    ),
    "T1059.003": MitreTechniqueDef(
        "T1059.003",
        "Windows Command Shell",
        ("Execution",),
        ("cmd.exe", "batch script", "command prompt"),
    ),
    "T1059.004": MitreTechniqueDef(
        "T1059.004",
        "Unix Shell",
        ("Execution",),
        ("bash script", "/bin/sh", "linux backdoor", "reverse shell"),
    ),
    "T1059.005": MitreTechniqueDef(
        "T1059.005",
        "Visual Basic",
        ("Execution",),
        ("vbscript", "vba macro", "wscript"),
    ),
    "T1059.006": MitreTechniqueDef(
        "T1059.006",
        "Python",
        ("Execution",),
        ("malicious pickle", "pypi", "python backdoor", "python webshell", "setup.py"),
    ),
    "T1059.007": MitreTechniqueDef(
        "T1059.007",
        "JavaScript",
        ("Execution",),
        ("node.js", "runinthiscontext", "postinstall", "javascript dropper", "npm package"),
    ),
    "T1204.002": MitreTechniqueDef(
        "T1204.002",
        "Malicious File",
        ("Execution",),
        ("clickfix", "trojanized", "password-protected zip", "fake installer", "game cheat", "malicious attachment"),
    ),
    "T1053.005": MitreTechniqueDef(
        "T1053.005",
        "Scheduled Task",
        ("Execution", "Persistence", "Privilege Escalation"),
        ("scheduled task", "schtasks"),
    ),
    # Persistence
    "T1505.003": MitreTechniqueDef(
        "T1505.003",
        "Web Shell",
        ("Persistence",),
        ("webshell", "web shell", "aspx shell", "china chopper"),
    ),
    "T1547.001": MitreTechniqueDef(
        "T1547.001",
        "Registry Run Keys / Startup Folder",
        ("Persistence", "Privilege Escalation"),
        ("run key", "startup folder", "registry persistence"),
    ),
    "T1543.003": MitreTechniqueDef(
        "T1543.003",
        "Windows Service",
        ("Persistence", "Privilege Escalation"),
        ("malicious service", "windows service", "sc.exe create"),
    ),
    # Privilege Escalation & Defense Evasion
    "T1068": MitreTechniqueDef(
        "T1068",
        "Exploitation for Privilege Escalation",
        ("Privilege Escalation",),
        (
            "privilege escalation", "elevation of privilege", "local privilege", "lpe ", " eop",
            "kernel exploit", "clfs", "byovd", "vulnerable driver", "loldrivers", "kernel driver",
            "sandbox escape", "container escape", "root privileges", "system privileges",
        ),
    ),
    "T1562.001": MitreTechniqueDef(
        "T1562.001",
        "Disable or Modify Tools",
        ("Defense Evasion",),
        ("edr killer", "edr bypass", "byovd", "disable antivirus", "amsi bypass", "tamper protection", "kill av"),
    ),
    "T1027": MitreTechniqueDef(
        "T1027",
        "Obfuscated Files or Information",
        ("Defense Evasion",),
        ("obfuscated", "base64", "packed payload", "steganography", "encrypted payload", "memory-resident"),
    ),
    "T1218": MitreTechniqueDef(
        "T1218",
        "System Binary Proxy Execution",
        ("Defense Evasion",),
        ("lolbin", "lolbas", "mshta", "rundll32", "regsvr32", "certutil", "msiexec", "living off the land"),
    ),
    "T1055": MitreTechniqueDef(
        "T1055",
        "Process Injection",
        ("Defense Evasion", "Privilege Escalation"),
        ("process injection", "dll injection", "process hollowing", "shellcode injection", "reflective"),
    ),
    "T1620": MitreTechniqueDef(
        "T1620",
        "Reflective Code Loading",
        ("Defense Evasion",),
        ("in-memory", "fileless", "memory-resident", "reflective load"),
    ),
    # Credential Access
    "T1003.001": MitreTechniqueDef(
        "T1003.001",
        "LSASS Memory",
        ("Credential Access",),
        ("lsass", "mimikatz", "credential dump", "ad credentials"),
    ),
    "T1003.003": MitreTechniqueDef(
        "T1003.003",
        "NTDS",
        ("Credential Access",),
        ("ntds.dit", "dcsync", "domain controller dump"),
    ),
    "T1555.003": MitreTechniqueDef(
        "T1555.003",
        "Credentials from Web Browsers",
        ("Credential Access",),
        (
            "infostealer", "info stealer", "stealer", "lumma", "redline", "vidar", "raccoon stealer",
            "browser passwords", "browser credentials", "login data", "wallet extension",
        ),
    ),
    "T1539": MitreTechniqueDef(
        "T1539",
        "Steal Web Session Cookie",
        ("Credential Access",),
        ("session cookie", "cookie theft", "cookies", "session hijack", "aitm", "adversary-in-the-middle"),
    ),
    "T1528": MitreTechniqueDef(
        "T1528",
        "Steal Application Access Token",
        ("Credential Access",),
        ("oauth", "device code", "access token", "bearer token", "github token", "npm token", "api key", "secret exfiltration"),
    ),
    "T1606.002": MitreTechniqueDef(
        "T1606.002",
        "SAML Tokens",
        ("Credential Access",),
        ("saml token", "golden saml", "token forgery", "jwt bypass"),
    ),
    "T1552": MitreTechniqueDef(
        "T1552",
        "Unsecured Credentials",
        ("Credential Access",),
        ("running config", "harvest credentials", "credential theft", "secrets", ".env", "imds", "metadata service"),
    ),
    "T1558.003": MitreTechniqueDef(
        "T1558.003",
        "Kerberoasting",
        ("Credential Access",),
        ("kerberoast", "tgs ticket", "as-rep roast"),
    ),
    # Discovery & Lateral Movement
    "T1087": MitreTechniqueDef(
        "T1087",
        "Account Discovery",
        ("Discovery",),
        ("active directory enumeration", "bloodhound", "sharphound", "ad enumeration"),
    ),
    "T1021": MitreTechniqueDef(
        "T1021",
        "Remote Services",
        ("Lateral Movement",),
        ("lateral movement", "psexec", "winrm", "wmiexec", "smbexec", "rdp pivot"),
    ),
    # Command & Control
    "T1219": MitreTechniqueDef(
        "T1219",
        "Remote Access Software",
        ("Command and Control",),
        (
            "rmm", "lolrmm", "anydesk", "screenconnect", "connectwise", "splashtop",
            "teamviewer", "simplehelp", "meshagent", "rustdesk", "atera", "superops",
        ),
    ),
    "T1071.001": MitreTechniqueDef(
        "T1071.001",
        "Web Protocols",
        ("Command and Control",),
        ("cobalt strike", "beacon", "sliver", "havoc", "c2 server", "command and control", "c2 infrastructure"),
    ),
    "T1090": MitreTechniqueDef(
        "T1090",
        "Proxy",
        ("Command and Control",),
        ("socks proxy", "reverse proxy", "frp", "chisel", "ngrok", "cloudflare tunnel", "trycloudflare"),
    ),
    "T1102": MitreTechniqueDef(
        "T1102",
        "Web Service",
        ("Command and Control",),
        ("etherhiding", "smart contract", "dead drop", "telegram c2", "discord webhook", "surge.sh", "github c2"),
    ),
    "T1105": MitreTechniqueDef(
        "T1105",
        "Ingress Tool Transfer",
        ("Command and Control",),
        ("loader", "dropper", "second-stage", "stage 2", "downloads and runs", "curl ", "certutil"),
    ),
    # Exfiltration & Impact
    "T1041": MitreTechniqueDef(
        "T1041",
        "Exfiltration Over C2 Channel",
        ("Exfiltration",),
        ("exfiltrat", "data theft", "stolen data", "data breach"),
    ),
    "T1486": MitreTechniqueDef(
        "T1486",
        "Data Encrypted for Impact",
        ("Impact",),
        ("ransomware", "encryptor", "double extortion", "leak site", "lockbit", "ransomhub", "akira", "black basta", "cl0p", "qilin"),
    ),
    "T1496": MitreTechniqueDef(
        "T1496",
        "Resource Hijacking",
        ("Impact",),
        ("cryptominer", "monero miner", "xmrig", "cryptojacking"),
    ),
}

# Fallback mapping from ASTIC primary attack vectors when no fine-grained phrase matched
VECTOR_TO_MITRE: dict[str, tuple[str, ...]] = {
    "Edge / VPN Appliance Exploit": ("T1133", "T1190"),
    "Supply Chain Compromise": ("T1195.002",),
    "Authentication Bypass": ("T1190", "T1078"),
    "Remote Code Execution": ("T1190",),
    "Ransomware & Extortion": ("T1486",),
    "Privilege Escalation": ("T1068",),
    "SQL / Command Injection": ("T1190", "T1059"),
    "Deserialization": ("T1190",),
    "Path Traversal & File Disclosure": ("T1190",),
    "SSRF & Request Forgery": ("T1190",),
    "Phishing & Identity / AiTM": ("T1566", "T1539"),
    "Cloud & IAM Abuse": ("T1078.004",),
    "Memory Corruption": ("T1068",),
}

MITRE_ID_RE = re.compile(r"\bT1\d{3}(?:\.\d{3})?\b")


def infer_mitre_techniques(
    title: str,
    summary: str = "",
    attack_vectors: Iterable[str] = (),
    *,
    max_inferred: int = 5,
) -> tuple[list[str], list[str]]:
    """Return (explicit_ids, inferred_ids) for an article or cluster text."""
    combined = f"{title} {summary}"
    explicit = sorted({m.upper() for m in MITRE_ID_RE.findall(combined)})
    explicit_set = set(explicit)

    text_lower = f" {combined.lower()} "
    scored: list[tuple[int, str]] = []
    for tid, defn in MITRE_CATALOG.items():
        if tid in explicit_set or not defn.keywords:
            continue
        hits = sum(1 for kw in defn.keywords if kw in text_lower)
        if hits > 0:
            scored.append((hits, tid))

    scored.sort(key=lambda pair: (-pair[0], pair[1]))
    inferred: list[str] = [tid for _, tid in scored[:max_inferred]]

    # If still empty, apply conservative vector-level fallback
    if not explicit and not inferred:
        for vec in attack_vectors:
            for tid in VECTOR_TO_MITRE.get(vec, ()):
                if tid not in inferred:
                    inferred.append(tid)
                if len(inferred) >= 2:
                    break
            if len(inferred) >= 2:
                break

    return explicit, inferred


def describe_mitre_technique(technique_id: str, *, source: str = "explicit") -> dict[str, object]:
    """Return rich ATT&CK metadata dict for UI & API responses."""
    tid = technique_id.upper().strip()
    defn = MITRE_CATALOG.get(tid)
    if defn is None and "." in tid:
        parent = MITRE_CATALOG.get(tid.split(".", 1)[0])
        if parent:
            return {
                "id": tid,
                "name": f"{parent.name} (Sub-technique)",
                "tactics": list(parent.tactics),
                "url": f"https://attack.mitre.org/techniques/{tid.replace('.', '/')}/",
                "source": source,
            }
    if defn is None:
        return {
            "id": tid,
            "name": f"ATT&CK Technique {tid}",
            "tactics": ["Enterprise ATT&CK"],
            "url": f"https://attack.mitre.org/techniques/{tid.replace('.', '/')}/",
            "source": source,
        }
    return {
        "id": defn.technique_id,
        "name": defn.name,
        "tactics": list(defn.tactics),
        "url": defn.url,
        "source": source,
    }


def build_mitre_details(
    technique_ids: Iterable[str],
    *,
    explicit_ids: set[str] | None = None,
    actor_ids: set[str] | None = None,
) -> list[dict[str, object]]:
    exp = {t.upper() for t in (explicit_ids or set())}
    act = {t.upper() for t in (actor_ids or set())}
    seen: set[str] = set()
    details: list[dict[str, object]] = []
    for raw in technique_ids:
        tid = raw.upper().strip()
        if not tid or tid in seen:
            continue
        seen.add(tid)
        if tid in exp:
            src = "explicit"
        elif tid in act:
            src = "actor_profile"
        else:
            src = "inferred"
        details.append(describe_mitre_technique(tid, source=src))
    return details

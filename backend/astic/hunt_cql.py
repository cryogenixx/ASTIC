from __future__ import annotations

import json
import re
from typing import Any

import urllib3

from .config import settings
from .database import Database, utc_now_iso
from .models import ClusterOut, CqlHuntOut, IOCOut


def _cql_str_list(values: list[str], limit: int = 12) -> str:
    cleaned = [v.replace("\\", "\\\\").replace('"', '\\"') for v in values[:limit] if v]
    return ", ".join(f'"{v}"' for v in cleaned)


def _build_ioc_sweep_cql(iocs: list[IOCOut]) -> str | None:
    if not iocs:
        return None
    sha256s = [i.value for i in iocs if i.ioc_type == "sha256"]
    ips = [i.value for i in iocs if i.ioc_type == "ip"]
    domains = [i.value for i in iocs if i.ioc_type == "domain"]
    urls = [i.value for i in iocs if i.ioc_type == "url"]

    earliest_exp = min(i.expires_at for i in iocs)
    blocks: list[str] = [
        f"// ASTIC Short-Lived Active IOC Sweep ({len(iocs)} active IOC(s); earliest expiry: {earliest_exp})",
        "// Pyramid of Pain reminder: pair this ephemeral IOC sweep with the behavioral TTP hunt above.",
    ]

    clauses: list[str] = []
    if sha256s:
        clauses.append(f'(#event_simpleName=/^(ProcessRollup2|PeFileWritten|DriverLoad)$/ AND in(field="SHA256HashData", values=[{_cql_str_list(sha256s)}]))')
    if ips:
        clauses.append(f'(#event_simpleName=/^(NetworkConnectIP4|NetworkReceiveAcceptIP4)$/ AND in(field="RemoteAddressIP4", values=[{_cql_str_list(ips)}]))')
    if domains:
        clauses.append(f'(#event_simpleName=DnsRequest AND in(field="DomainName", values=[{_cql_str_list(domains)}, ignoreCase=true]))')
    if urls:
        url_hosts = sorted({re.sub(r"^https?://([^/:]+).*$", r"\1", u, flags=re.I) for u in urls if "://" in u})
        if url_hosts:
            clauses.append(f'(#event_simpleName=/^(DnsRequest|HttpRequestDetect)$/ AND in(field="DomainName", values=[{_cql_str_list(url_hosts)}, ignoreCase=true]))')

    if not clauses:
        return None

    blocks.append(" OR\n".join(clauses))
    blocks.append(
        '| groupBy([ComputerName, UserName, #event_simpleName, ImageFileName, DomainName, RemoteAddressIP4, SHA256HashData], function=[count(as=Hits), min(@timestamp, as=FirstSeen), max(@timestamp, as=LastSeen)])'
    )
    blocks.append("| sort(Hits, order=desc, limit=100)")
    return "\n".join(blocks)


def _select_behavioral_hunt(cluster: ClusterOut) -> tuple[str, str, list[str], str, list[str]]:
    """Select and tailor a behavioral CrowdStrike LogScale CQL hunt query for the cluster."""
    vec = (cluster.primary_attack_vector or "").lower()
    text = f"{cluster.title} {cluster.summary} {' '.join(cluster.attack_vectors)} {' '.join(cluster.mitre_techniques)}".lower()
    actors = ", ".join(cluster.threat_actors) if cluster.threat_actors else "tracked adversary"
    cves_label = ", ".join(cluster.cves[:3]) if cluster.cves else "associated tradecraft"

    # 1. BYOVD / LOLDrivers
    if "byovd" in vec or "loldrivers" in text or "vulnerable driver" in text or "t1562.001" in text:
        title = f"Hunt: BYOVD Vulnerable Driver Load & EDR Tampering ({cves_label})"
        hypothesis = (
            f"Adversaries ({actors}) may drop and load known-vulnerable signed kernel drivers from user-writable paths "
            f"to terminate EDR sensors or escalate to SYSTEM (MITRE T1068, T1562.001)."
        )
        sources = ["DriverLoad", "ProcessRollup2", "ServiceStarted"]
        cql = (
            "// ASTIC Draft Behavioral Hunt — BYOVD / Vulnerable Kernel Driver Load (T1068 / T1562.001)\n"
            "#event_simpleName=DriverLoad\n"
            "| ImageFileName=/\\\\(Users|ProgramData|Windows\\\\Temp|PerfLogs)\\\\.+\\.sys$/i\n"
            "  OR BaseFileName=/^(rtcore64|dbutil_2_3|procexp152|zam64|zamguard64|truesight|gdrv|iqvw64e|mhyprot2|ene|winring0x64)\\.sys$/i\n"
            "| join(query={#event_simpleName=ProcessRollup2 | select([aid, ComputerName, UserName, FileName, CommandLine])}, field=aid, include=[UserName, FileName, CommandLine], mode=left)\n"
            "| groupBy([ComputerName, BaseFileName, ImageFileName, SHA256HashData, SigningStatus], function=[count(as=Loads), collect([UserName, CommandLine], limit=5)])\n"
            "| sort(Loads, order=desc, limit=100)"
        )
        tuning = [
            "Filter out approved hardware vendor driver update paths signed by your OEM baseline.",
            "Cross-check SHA256HashData against ASTIC's LOLDrivers IOC table and prioritize unsigned or revoked certs.",
        ]
        return title, hypothesis, sources, cql, tuning

    # 2. RMM Tool Abuse
    if "rmm" in vec or "lolrmm" in text or "t1219" in text or any(k in text for k in ("anydesk", "screenconnect", "atera", "rustdesk", "meshagent", "tactical rmm", "simplehelp")):
        title = f"Hunt: Unauthorized RMM Tool Execution & Child Shells ({actors})"
        hypothesis = (
            f"Threat actors ({actors}) increasingly abuse legitimate RMM utilities (AnyDesk, ScreenConnect, Atera, RustDesk, MeshAgent) "
            f"for persistent hands-on-keyboard access without deploying custom RATs (MITRE T1219)."
        )
        sources = ["ProcessRollup2", "NetworkConnectIP4", "DnsRequest"]
        cql = (
            "// ASTIC Draft Behavioral Hunt — Legitimate RMM Tool Abuse & Suspicious Child Processes (T1219)\n"
            "#event_simpleName=ProcessRollup2\n"
            "| FileName=/^(anydesk|screenconnect\\.clientservice|ateraagent|rustdesk|meshagent|tacticalrmm|simplehelp|splashtop|teamviewer).*\\.exe$/i\n"
            "  OR ParentBaseFileName=/^(anydesk|screenconnect|ateraagent|rustdesk|meshagent|tacticalrmm|simplehelp).*\\.exe$/i\n"
            "| case {\n"
            "    FileName=/^(cmd|powershell|pwsh|whoami|net|nltest|nltest|wmic|rundll32)\\.exe$/i | Severity:=\"High - RMM Spawning Shell\";\n"
            "    ImageFileName=/\\\\(Users|Downloads|Temp|ProgramData)\\\\/i | Severity:=\"Medium - Portable RMM Path\";\n"
            "    * | Severity:=\"Low - Baseline RMM Audit\";\n"
            "  }\n"
            "| groupBy([Severity, ComputerName, UserName, ParentBaseFileName, FileName, CommandLine], function=[count(as=Executions), min(@timestamp, as=FirstSeen)])\n"
            "| sort(Severity, order=asc, limit=100)"
        )
        tuning = [
            "Add an allowlist filter excluding your IT helpdesk's sanctioned RMM product installed under Program Files.",
            "Prioritize portable RMM binaries executed from Users\\Downloads or AppData\\Local\\Temp.",
        ]
        return title, hypothesis, sources, cql, tuning

    # 3. ClickFix / PowerShell / LOLBins / Infostealer
    if "clickfix" in text or "lumma" in text or "t1204.001" in text or "lolbin" in text or "powershell" in text:
        title = f"Hunt: ClickFix / LOLBin Execution via Explorer & PowerShell ({actors})"
        hypothesis = (
            f"Users targeted by {actors} lures paste obfuscated PowerShell or mshta commands into Win+R (explorer.exe parent) "
            f"to fetch second-stage infostealers and bypass EDR (MITRE T1204.001, T1059.001)."
        )
        sources = ["ProcessRollup2", "ScriptControlScanInfo", "DnsRequest"]
        cql = (
            "// ASTIC Draft Behavioral Hunt — ClickFix / Win+R LOLBin & Encoded PowerShell Execution (T1204.001, T1059.001)\n"
            "#event_simpleName=ProcessRollup2\n"
            "| ParentBaseFileName=/^(explorer|winword|excel|outlook|chrome|msedge)\\.exe$/i\n"
            "| FileName=/^(powershell|pwsh|mshta|cmd|wscript|cscript|rundll32|certutil|bitsadmin)\\.exe$/i\n"
            "| CommandLine=/(-enc|-encodedcommand|iwr\\s|irm\\s|invoke-webrequest|invoke-restmethod|downloadstring|frombase64string|http(s)?:\\/\\/|mshta\\s+http)/i\n"
            "| groupBy([ComputerName, UserName, ParentBaseFileName, FileName, CommandLine], function=[count(as=Events), min(@timestamp, as=FirstSeen), max(@timestamp, as=LastSeen)])\n"
            "| sort(FirstSeen, order=desc, limit=100)"
        )
        tuning = [
            "Exclude signed internal IT logon scripts matching known UNC paths.",
            "Pivot on matching ComputerName in DnsRequest within ±5 minutes to uncover active stealer C2 domains.",
        ]
        return title, hypothesis, sources, cql, tuning

    # 4. Supply Chain / CI-CD Secret Exfiltration
    if "supply chain" in vec or "t1195" in text or "npm" in text or "pypi" in text or "github actions" in text:
        title = f"Hunt: Malicious Package Post-Install & CI/CD Secret Exfiltration"
        hypothesis = (
            "Compromised npm/PyPI packages execute post-install hooks under developer workstations or build runners "
            "to harvest environment variables, cloud tokens, and SSH keys and exfiltrate them over HTTP/DNS (MITRE T1195.002)."
        )
        sources = ["ProcessRollup2", "NetworkConnectIP4", "DnsRequest"]
        cql = (
            "// ASTIC Draft Behavioral Hunt — Package Manager Post-Install Shell & Secret Exfil (T1195.002)\n"
            "#event_simpleName=ProcessRollup2\n"
            "| ParentBaseFileName=/^(node|npm|npx|yarn|pnpm|python|python3|pip|pip3)(\\.exe)?$/i\n"
            "| FileName=/^(curl|wget|sh|bash|powershell|pwsh|cmd|nc|ncat)(\\.exe)?$/i\n"
            "| CommandLine=/(GITHUB_TOKEN|AWS_SECRET|NPM_TOKEN|\\.aws\\/credentials|\\.ssh\\/id_|printenv|env\\s*\\||base64|webhook|discord|pastebin|oast)/i\n"
            "| groupBy([ComputerName, UserName, ParentBaseFileName, FileName, CommandLine], function=[count(as=Hits), min(@timestamp, as=FirstSeen)])\n"
            "| sort(FirstSeen, order=desc, limit=100)"
        )
        tuning = [
            "Scope first to CI/CD runner host groups and developer workstations.",
            "Correlate outbound NetworkConnectIP4 destinations against approved artifact registries (npmjs.org, pypi.org, github.com).",
        ]
        return title, hypothesis, sources, cql, tuning

    # 5. Edge / VPN Appliance Exploit & Post-Exploitation
    if "edge / vpn" in vec or "t1190" in text or "t1505.003" in text or any(v in text for v in ("fortios", "ivanti", "cisco ios", "palo alto", "vpn")):
        title = f"Hunt: Post-Exploitation Webshells, Tunneling & Lateral Movement ({cves_label})"
        hypothesis = (
            f"Following exploitation of internet-facing edge/VPN appliances ({cves_label}) by {actors}, attackers deploy "
            f"webshells, harvest AD credentials, and pivot internally via SOCKS proxies or stolen VPN sessions (T1190, T1505.003)."
        )
        sources = ["ProcessRollup2", "NetworkConnectIP4", "UserLogon"]
        cql = (
            f"// ASTIC Draft Behavioral Hunt — Edge Appliance Post-Exploit Pivot & Webshell Activity ({cves_label})\n"
            "(#event_simpleName=ProcessRollup2\n"
            "  AND ParentBaseFileName=/^(httpd|nginx|apache2|java|w3wp|python3?|node)(\\.exe)?$/i\n"
            "  AND FileName=/^(sh|bash|dash|cmd|powershell|python3?|perl|curl|wget|nc|whoami|id)(\\.exe)?$/i)\n"
            "OR\n"
            "(#event_simpleName=ProcessRollup2\n"
            "  AND CommandLine=/(chisel|ligolo|frpc|plink|ssh\\s+-R|ssh\\s+-D|lsass|comsvcs\\.dll|ntdsutil)/i)\n"
            "| groupBy([ComputerName, UserName, ParentBaseFileName, FileName, CommandLine], function=[count(as=Hits), min(@timestamp, as=FirstSeen)])\n"
            "| sort(FirstSeen, order=desc, limit=100)"
        )
        tuning = [
            "Filter DMZ/appliance-adjacent jump hosts and domain controllers first.",
            "Pair with firewall/VPN syslog ingestion for anomalous admin REST API calls and impossible-travel VPN logins.",
        ]
        return title, hypothesis, sources, cql, tuning

    # 6. Privilege Escalation (Windows CLFS / Kernel)
    if "privilege escalation" in vec or "t1068" in text or "clfs" in text:
        title = f"Hunt: Kernel Privilege Escalation & Unexpected SYSTEM Shells ({cves_label})"
        hypothesis = (
            f"Local privilege escalation exploits ({cves_label}) allow low-privileged users to spawn SYSTEM-level shells "
            f"or execute unsigned payloads from writable user directories (MITRE T1068)."
        )
        sources = ["ProcessRollup2", "PeFileWritten"]
        cql = (
            f"// ASTIC Draft Behavioral Hunt — Local Privilege Escalation & SYSTEM Shell Spawning ({cves_label})\n"
            "#event_simpleName=ProcessRollup2\n"
            "| UserSid=\"S-1-5-18\"\n"
            "| ImageFileName=/\\\\(Users|ProgramData|Temp|PerfLogs)\\\\/i\n"
            "  OR (FileName=/^(cmd|powershell|pwsh)\\.exe$/i AND ParentBaseFileName!=/^(services|svchost|msiexec|ccmexec|taniumclient)\\.exe$/i)\n"
            "| groupBy([ComputerName, ParentBaseFileName, FileName, ImageFileName, CommandLine], function=[count(as=Hits), min(@timestamp, as=FirstSeen)])\n"
            "| sort(Hits, order=asc, limit=100)"
        )
        tuning = [
            "Baseline approved endpoint management agents (SCCM, Intune, Jamf, Tanium) that legitimately spawn SYSTEM scripts.",
            "Focus on low-frequency (Hits=1-3) occurrences across workstations and member servers.",
        ]
        return title, hypothesis, sources, cql, tuning

    # 7. Ransomware & Extortion
    if "ransomware" in vec or "ransom" in text or "t1486" in text or "t1490" in text:
        title = f"Hunt: Pre-Ransomware Shadow Copy Deletion & Lateral Tooling ({actors})"
        hypothesis = (
            f"Ransomware affiliates ({actors}) inhibit system recovery (vssadmin/wbadmin/bcdedit) and stage lateral "
            f"deployment tools before mass encryption (MITRE T1490, T1486)."
        )
        sources = ["ProcessRollup2", "FileRenameInfo"]
        cql = (
            "// ASTIC Draft Behavioral Hunt — Recovery Inhibition & Pre-Ransomware Staging (T1490, T1486)\n"
            "#event_simpleName=ProcessRollup2\n"
            "| CommandLine=/(vssadmin.*delete\\s+shadows|wmic.*shadowcopy\\s+delete|wbadmin\\s+delete\\s+catalog|bcdedit.*recoveryenabled\\s+no|wevtutil\\s+cl)/i\n"
            "| groupBy([ComputerName, UserName, ParentBaseFileName, FileName, CommandLine], function=[count(as=Hits), min(@timestamp, as=FirstSeen)])\n"
            "| sort(FirstSeen, order=desc, limit=100)"
        )
        tuning = [
            "Exclude scheduled enterprise backup agent accounts if they invoke shadow copy pruning.",
            "Escalate any match immediately to IR — shadow copy deletion has near-zero benign volume on endpoints.",
        ]
        return title, hypothesis, sources, cql, tuning

    # 8. Identity / Phishing / AiTM / Okta / Entra
    if "phishing" in vec or "identity" in vec or "cloud" in vec or "okta" in text or "entra" in text or "t1528" in text:
        title = f"Hunt: Identity / AiTM Token Theft & Help-Desk MFA Reset Abuse ({actors})"
        hypothesis = (
            f"Adversaries ({actors}) target SSO/IdP sessions via device-code phishing, AiTM reverse proxies, or help-desk "
            f"social engineering to register rogue MFA factors and replay session tokens (MITRE T1528, T1566)."
        )
        sources = ["IdP / Okta / Entra Audit Logs", "UserLogon", "NetworkConnectIP4"]
        cql = (
            "// ASTIC Draft Behavioral Hunt — Identity / IdP Rogue MFA Enrollment & Token Replay (T1528, T1556)\n"
            "#Vendor=/^(okta|microsoft|azure)$/i\n"
            "| event.action=/^(user\\.mfa\\.factor\\.activate|user\\.mfa\\.factor\\.reset_all|user\\.session\\.start|Add-MsolRoleMember|DeviceCode)$/i\n"
            "| groupBy([user.name, source.ip, source.geo.country_name, event.action], function=[count(as=Events), collect([user_agent.original], limit=3)])\n"
            "| Events>=2\n"
            "| sort(Events, order=desc, limit=100)"
        )
        tuning = [
            "Filter out corporate VPN egress IPs and IT onboarding windows.",
            "Alert when MFA factor reset is followed within 30 minutes by enrollment from a new ASN or country.",
        ]
        return title, hypothesis, sources, cql, tuning

    # 9. Generic High-Relevance Behavioral Hunt fallback
    mitre_str = ", ".join(cluster.mitre_techniques[:4]) or "Behavioral TTPs"
    title = f"Hunt: Behavioral Triage for {cluster.primary_attack_vector} ({cves_label})"
    hypothesis = (
        f"Investigate anomalous process execution, suspicious external connections, and newly written binaries associated "
        f"with {cluster.title} ({mitre_str})."
    )
    sources = ["ProcessRollup2", "NetworkConnectIP4", "DnsRequest"]
    cql = (
        f"// ASTIC Draft Behavioral Hunt — {cluster.primary_attack_vector} ({mitre_str})\n"
        "#event_simpleName=ProcessRollup2\n"
        "| FileName=/^(powershell|pwsh|cmd|rundll32|mshta|curl|wget|certutil|python3?)(\\.exe)?$/i\n"
        "| ImageFileName=/\\\\(Users|Temp|ProgramData)\\\\/i OR CommandLine=/(http(s)?:\\/\\/|-enc|base64|bypass)/i\n"
        "| groupBy([ComputerName, UserName, ParentBaseFileName, FileName, CommandLine], function=[count(as=Hits), min(@timestamp, as=FirstSeen)])\n"
        "| sort(FirstSeen, order=desc, limit=100)"
    )
    tuning = [
        "Narrow ComputerName or aid scope to asset groups running the affected vendor platforms: "
        + (", ".join(cluster.vendors) if cluster.vendors else "internet-facing & high-value endpoints") + ".",
        "Correlate process findings with active Sigma/YARA rules published in ASTIC's Detection Content stream.",
    ]
    return title, hypothesis, sources, cql, tuning


def _try_llm_refine_cql(cluster: ClusterOut, draft_cql: str, hypothesis: str) -> str | None:
    """Optionally refine the draft CQL query using configured ASTIC_LLM_API_KEY."""
    if not settings.llm_api_key:
        return None
    prompt = (
        "Refine this CrowdStrike Falcon LogScale CQL threat hunt query for accuracy and signal-to-noise. "
        "Return ONLY raw CQL with brief // comments, no markdown fences.\n"
        f"Threat: {cluster.title}\n"
        f"Vector: {cluster.primary_attack_vector} | CVEs: {', '.join(cluster.cves)} | MITRE: {', '.join(cluster.mitre_techniques)}\n"
        f"Hypothesis: {hypothesis}\n"
        f"Draft CQL:\n{draft_cql}"
    )
    pool = urllib3.PoolManager(timeout=urllib3.Timeout(connect=5.0, read=18.0))
    try:
        resp = pool.request(
            "POST",
            f"{settings.llm_base_url.rstrip('/')}/chat/completions",
            headers={
                "Authorization": f"Bearer {settings.llm_api_key}",
                "Content-Type": "application/json",
            },
            body=json.dumps(
                {
                    "model": settings.llm_model,
                    "temperature": 0.15,
                    "max_tokens": 550,
                    "messages": [
                        {"role": "system", "content": "You are a senior CrowdStrike threat hunter writing concise LogScale CQL queries."},
                        {"role": "user", "content": prompt},
                    ],
                }
            ).encode("utf-8"),
        )
        if resp.status >= 400:
            return None
        payload = json.loads(resp.data.decode("utf-8", errors="replace"))
        content = payload["choices"][0]["message"]["content"].strip()
        content = re.sub(r"^```[a-zA-Z]*\n|\n```$", "", content).strip()
        return content if content else None
    except Exception:
        return None


def generate_cql_hunt_for_cluster(
    db: Database,
    cluster: ClusterOut,
    *,
    allow_llm: bool = False,
) -> CqlHuntOut:
    """Generate a ready-to-tune CrowdStrike LogScale CQL hunt package for a threat cluster."""
    title, hypothesis, data_sources, cql_query, tuning_notes = _select_behavioral_hunt(cluster)
    active_iocs = db.list_active_iocs_for_cluster(cluster, limit=25)
    ioc_sweep = _build_ioc_sweep_cql(active_iocs)

    generated_by = "deterministic_template"
    if allow_llm and settings.llm_api_key:
        refined = _try_llm_refine_cql(cluster, cql_query, hypothesis)
        if refined:
            cql_query = refined
            generated_by = "llm_refined"

    pyramid_focus = (
        "Level 6 — TTPs & Behavior (Primary) + Active IOC Sweep"
        if ioc_sweep
        else "Level 6 — TTPs & Behavioral Detection (Pyramid of Pain Top Tier)"
    )

    return CqlHuntOut(
        cluster_id=cluster.id,
        cluster_title=cluster.title,
        title=title,
        hypothesis=hypothesis,
        pyramid_focus=pyramid_focus,
        data_sources=data_sources,
        mitre_techniques=cluster.mitre_techniques,
        cves=cluster.cves,
        active_ioc_count=len(active_iocs),
        cql_query=cql_query,
        ioc_sweep_cql=ioc_sweep,
        tuning_notes=tuning_notes,
        generated_by=generated_by,  # type: ignore[arg-type]
        generated_at=utc_now_iso(),
    )

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from .alerts import evaluate_alert_rules, seed_starter_alert_rules
from .clustering import rebuild_clusters
from .database import Database, utc_now_iso
from .extraction import extract_entities
from .models import CveEnrichment, ExposureMentionCreate, IOCCreate, RansomwareVictimCreate


def _hours_ago(hours: float) -> str:
    dt = datetime.now(timezone.utc) - timedelta(hours=hours)
    return dt.replace(microsecond=0).isoformat().replace("+00:00", "Z")


def seed_demo_data(db: Database) -> dict[str, int]:
    """Populate realistic multi-source CTI articles & CVE/KEV/EPSS enrichments for offline exploration."""
    sources = {s.name: s for s in db.list_sources()}

    def src_id(name_fragment: str) -> tuple[int, str]:
        for name, s in sources.items():
            if name_fragment.lower() in name.lower():
                return s.id, s.category
        first = next(iter(sources.values()))
        return first.id, first.category

    demo_cves = [
        CveEnrichment(
            cve_id="CVE-2026-21410",
            cvss_score=9.8,
            cvss_version="3.1",
            cvss_severity="CRITICAL",
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            epss_score=0.942,
            epss_percentile=0.998,
            in_kev=True,
            kev_date_added=_hours_ago(6)[:10],
            kev_due_date=(datetime.now(timezone.utc) + timedelta(days=14)).strftime("%Y-%m-%d"),
            kev_ransomware_use="Known",
            exploit_maturity="weaponized_kev",
            cwe_ids=["CWE-287", "CWE-78"],
            attack_vector="NETWORK",
            description="Pre-authentication authentication bypass leading to remote code execution in FortiOS SSL-VPN management interface.",
            poc_references=[
                "https://github.com/projectdiscovery/nuclei-templates/blob/main/http/cves/2026/CVE-2026-21410.yaml"
            ],
            updated_at=utc_now_iso(),
        ),
        CveEnrichment(
            cve_id="CVE-2026-20988",
            cvss_score=8.8,
            cvss_version="3.1",
            cvss_severity="HIGH",
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
            epss_score=0.761,
            epss_percentile=0.985,
            in_kev=True,
            kev_date_added=_hours_ago(18)[:10],
            kev_due_date=(datetime.now(timezone.utc) + timedelta(days=21)).strftime("%Y-%m-%d"),
            kev_ransomware_use="Unknown",
            exploit_maturity="weaponized_kev",
            cwe_ids=["CWE-502"],
            attack_vector="NETWORK",
            description="Unsafe deserialization in Ivanti Connect Secure administrative REST handler allows remote code execution.",
            poc_references=["https://www.exploit-db.com/exploits/52910"],
            updated_at=utc_now_iso(),
        ),
        CveEnrichment(
            cve_id="CVE-2026-24012",
            cvss_score=7.8,
            cvss_version="3.1",
            cvss_severity="HIGH",
            cvss_vector="CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
            epss_score=0.415,
            epss_percentile=0.961,
            in_kev=False,
            exploit_maturity="poc_available",
            cwe_ids=["CWE-416"],
            attack_vector="LOCAL",
            description="Use-after-free local privilege escalation in Windows Common Log File System (CLFS) driver.",
            poc_references=["https://github.com/security-research/CVE-2026-24012-poc"],
            updated_at=utc_now_iso(),
        ),
        CveEnrichment(
            cve_id="CVE-2026-19804",
            cvss_score=9.1,
            cvss_version="3.1",
            cvss_severity="CRITICAL",
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
            epss_score=0.618,
            epss_percentile=0.977,
            in_kev=False,
            exploit_maturity="active_exploitation",
            cwe_ids=["CWE-22"],
            attack_vector="NETWORK",
            description="Path traversal and arbitrary file read in Cisco IOS XE web management UI allows credential extraction.",
            poc_references=[],
            updated_at=utc_now_iso(),
        ),
        CveEnrichment(
            cve_id="CVE-2026-22105",
            cvss_score=6.5,
            cvss_version="3.1",
            cvss_severity="MEDIUM",
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
            epss_score=0.042,
            epss_percentile=0.680,
            in_kev=False,
            exploit_maturity="unproven",
            cwe_ids=["CWE-918"],
            attack_vector="NETWORK",
            description="Server-Side Request Forgery (SSRF) in GitLab webhook validator allows internal metadata enumeration.",
            poc_references=[],
            updated_at=utc_now_iso(),
        ),
        CveEnrichment(
            cve_id="CVE-2026-18442",
            cvss_score=9.3,
            cvss_version="3.1",
            cvss_severity="CRITICAL",
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N",
            epss_score=0.812,
            epss_percentile=0.991,
            in_kev=True,
            kev_date_added=_hours_ago(52)[:10],
            kev_due_date=(datetime.now(timezone.utc) + timedelta(days=11)).strftime("%Y-%m-%d"),
            kev_ransomware_use="Known",
            exploit_maturity="weaponized_kev",
            cwe_ids=["CWE-89"],
            attack_vector="NETWORK",
            description="Pre-authentication SQL injection in Palo Alto Networks Expedition migration tool allows full credential disclosure.",
            poc_references=["https://github.com/security-research/CVE-2026-18442-poc"],
            updated_at=utc_now_iso(),
        ),
        CveEnrichment(
            cve_id="CVE-2026-17310",
            cvss_score=8.1,
            cvss_version="3.1",
            cvss_severity="HIGH",
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
            epss_score=0.334,
            epss_percentile=0.942,
            in_kev=False,
            exploit_maturity="poc_available",
            cwe_ids=["CWE-288"],
            attack_vector="NETWORK",
            description="Authentication bypass in Apache OFBiz XML-RPC service allows unauthorized command execution.",
            poc_references=["https://www.exploit-db.com/exploits/52884"],
            updated_at=utc_now_iso(),
        ),
    ]

    for cve in demo_cves:
        db.upsert_cve(cve)

    demo_articles = [
        # Cluster 1: Fortinet Edge VPN Auth Bypass -> RCE (last 24h, 4 corroborated sources)
        (
            "CISA Known Exploited",
            "demo-kev-2026-21410",
            "CISA KEV: CVE-2026-21410 — Fortinet FortiOS Authentication Bypass & RCE",
            "https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=CVE-2026-21410",
            "Fortinet FortiOS SSL-VPN contains an authentication bypass and OS command injection vulnerability actively exploited in the wild by ransomware affiliates. Apply vendor updates immediately. MITRE T1190, T1059.",
            _hours_ago(3),
        ),
        (
            "Fortinet FortiGuard",
            "demo-fg-2026-21410",
            "FG-IR-26-041: Critical Pre-Auth Remote Code Execution in FortiOS SSL-VPN (CVE-2026-21410)",
            "https://www.fortiguard.com/psirt/FG-IR-26-041",
            "Fortinet has published emergency firmware patches addressing CVE-2026-21410, an unauthenticated authentication bypass leading to remote code execution on exposed FortiGate edge appliances.",
            _hours_ago(5),
        ),
        (
            "BleepingComputer",
            "demo-bc-2026-21410",
            "Fortinet zero-day CVE-2026-21410 actively exploited to deploy RansomHub encryptors",
            "https://www.bleepingcomputer.com/news/security/fortinet-cve-2026-21410-ransomhub/",
            "Incident responders confirm mass exploitation of CVE-2026-21410 across internet-facing FortiGate firewalls, with RansomHub operators deploying webshells and exfiltrating AD credentials (T1190, T1003.001).",
            _hours_ago(2),
        ),
        (
            "ProjectDiscovery Nuclei",
            "demo-nuclei-2026-21410",
            "Nuclei Templates v10.2.4 — Adds detection template for CVE-2026-21410 FortiOS SSL-VPN",
            "https://github.com/projectdiscovery/nuclei-templates/releases/tag/v10.2.4",
            "New detection content release adding safe version and endpoint validation Nuclei template for CVE-2026-21410 alongside updated edge VPN checks.",
            _hours_ago(1.5),
        ),

        # Cluster 2: Salt Typhoon Telecom Edge Espionage Campaign (last 24h, 3 sources)
        (
            "Google Threat Intelligence",
            "demo-gtig-salt-typhoon",
            "Salt Typhoon Targeting Telecom Edge Appliances via Cisco IOS XE Path Traversal (CVE-2026-19804)",
            "https://cloud.google.com/blog/topics/threat-intelligence/salt-typhoon-cisco-ios-xe-cve-2026-19804",
            "Google Threat Intelligence tracks Salt Typhoon exploiting CVE-2026-19804 path traversal in Cisco IOS XE edge routers to harvest running configs and establish stealthy SOCKS proxies (T1190, T1090, T1552).",
            _hours_ago(7),
        ),
        (
            "CISA Cybersecurity Advisories",
            "demo-cisa-salt-typhoon",
            "Joint Advisory: PRC State-Sponsored Salt Typhoon Exploiting Cisco IOS XE CVE-2026-19804",
            "https://www.cisa.gov/news-events/cybersecurity-advisories/aa26-352a",
            "CISA, NSA, and UK NCSC warn network defenders that Salt Typhoon is actively exploiting Cisco IOS XE path traversal CVE-2026-19804 to maintain persistent access across telecommunications infrastructure.",
            _hours_ago(6),
        ),
        (
            "UK NCSC",
            "demo-ncsc-salt-typhoon",
            "NCSC & CERT-EU Guidance on Detecting Salt Typhoon Edge Device Persistence (CVE-2026-19804)",
            "https://www.ncsc.gov.uk/news/salt-typhoon-edge-device-hardening",
            "Joint international bulletin outlining hunting guidance, router configuration integrity checks, and log telemetry to uncover Salt Typhoon activity abusing CVE-2026-19804.",
            _hours_ago(4.5),
        ),

        # Cluster 3: Ivanti Connect Secure Deserialization KEV (last 24h, 2 sources)
        (
            "CISA Known Exploited",
            "demo-kev-2026-20988",
            "CISA KEV: CVE-2026-20988 — Ivanti Connect Secure Unsafe Deserialization RCE",
            "https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=CVE-2026-20988",
            "Ivanti Connect Secure contains an unsafe deserialization flaw in the admin REST endpoint. Exploited in the wild; federal agencies must remediate by due date.",
            _hours_ago(16),
        ),
        (
            "Huntress",
            "demo-huntress-2026-20988",
            "Active Exploitation of Ivanti Connect Secure CVE-2026-20988 Using Custom Python Webshells",
            "https://www.huntress.com/blog/ivanti-connect-secure-cve-2026-20988-exploitation",
            "Huntress SOC analysts observed post-exploitation chains following CVE-2026-20988 unsafe deserialization, dropping memory-resident implants and pivoting via stolen SAML tokens (T1505.003, T1606.002).",
            _hours_ago(11),
        ),

        # Cluster 4: Supply Chain Compromise — Malicious npm & PyPI CI/CD Secret Stealer (last 24h, 3 sources)
        (
            "Socket.dev",
            "demo-socket-npm-cicd",
            "Supply Chain Alert: Typosquatted npm and PyPI Packages Exfiltrating GitHub Actions Secrets",
            "https://socket.dev/blog/typosquatted-npm-pypi-github-actions-secret-stealer",
            "Socket researchers uncovered a coordinated supply chain compromise across 19 malicious npm and PyPI packages that execute post-install hooks inside GitHub Actions runners to steal OIDC tokens and cloud keys (T1195.002).",
            _hours_ago(8),
        ),
        (
            "GitHub Security Blog",
            "demo-gh-cicd-supply-chain",
            "Defending CI/CD Pipelines Against Malicious npm and PyPI Package Post-Install Secret Exfiltration",
            "https://github.blog/security/supply-chain-security/defending-cicd-malicious-packages/",
            "Following a wave of typosquatted npm and PyPI packages targeting GitHub Actions runners, GitHub outlines workflow pinning, OIDC hardening, and Dependabot alerts to stop supply chain credential theft (T1195.002).",
            _hours_ago(5.5),
        ),
        (
            "The Hacker News",
            "demo-thn-npm-supply-chain",
            "Malicious npm and PyPI Packages Caught Stealing GitHub Actions CI/CD Secrets in Supply Chain Attack",
            "https://thehackernews.com/2026/12/malicious-npm-pypi-github-actions-supply-chain.html",
            "Developers warned over a new supply chain attack using typosquatted npm and PyPI libraries to harvest AWS and GitHub Actions tokens during automated CI/CD builds.",
            _hours_ago(4),
        ),

        # Cluster 5: Microsoft Windows CLFS Privilege Escalation PoC (last 24h, 2 sources)
        (
            "Microsoft MSRC",
            "demo-msrc-2026-24012",
            "December Security Update Analysis: Windows CLFS Driver Elevation of Privilege (CVE-2026-24012)",
            "https://msrc.microsoft.com/blog/2026/12/windows-clfs-cve-2026-24012/",
            "Microsoft released patches for CVE-2026-24012, a use-after-free elevation of privilege vulnerability in the Windows CLFS kernel driver allowing SYSTEM privileges.",
            _hours_ago(22),
        ),
        (
            "Red Canary",
            "demo-rc-2026-24012",
            "Public PoC Released for Windows CLFS Privilege Escalation CVE-2026-24012 — Detection Opportunities",
            "https://redcanary.com/blog/windows-clfs-cve-2026-24012-detection/",
            "A working proof-of-concept exploit for CVE-2026-24012 is now public on GitHub. Red Canary shares telemetry signatures for anomalous CLFS BLF file creation and SYSTEM token theft (T1068).",
            _hours_ago(14),
        ),

        # Cluster 6: ClickFix Phishing & Lumma Stealer Tradecraft (last 24h, 2 sources)
        (
            "The DFIR Report",
            "demo-dfir-clickfix-lumma",
            "ClickFix Social Engineering Campaigns Delivering Lumma Stealer via PowerShell Clipboard Lures",
            "https://thedfirreport.com/2026/12/clickfix-lumma-stealer-tradecraft/",
            "Detailed DFIR case study examining ClickFix phishing lures tricking users into pasting obfuscated PowerShell commands into Win+R Run dialog to deploy Lumma Stealer and bypass EDR (T1204.001, T1059.001).",
            _hours_ago(19),
        ),
        (
            "Unit 42",
            "demo-u42-clickfix-lumma",
            "Tracking the Evolution of ClickFix Phishing Chains Distributing Lumma Stealer Across Enterprises",
            "https://unit42.paloaltonetworks.com/clickfix-phishing-lumma-stealer-2026/",
            "Unit 42 observes a 3x surge in ClickFix social engineering campaigns abusing fake browser verification prompts to execute PowerShell loaders and deliver Lumma Stealer (T1204.001, T1555).",
            _hours_ago(12),
        ),

        # Cluster 7: Detection Content Release — SigmaHQ & Elastic Detection Rules (last 24h, 2 sources)
        (
            "SigmaHQ",
            "demo-sigma-r2026-12",
            "SigmaHQ Release r2026-12-18: New Detection Rules for ClickFix, BYOVD Drivers, and Edge VPN Abuse",
            "https://github.com/SigmaHQ/sigma/releases/tag/r2026-12-18",
            "Adds 42 new Sigma detection rules covering PowerShell Win+R RunMRU ClickFix execution, vulnerable BYOVD kernel driver loads, and Entra ID device code phishing (T1059.001, T1068, T1528).",
            _hours_ago(9),
        ),
        (
            "Elastic Detection Rules",
            "demo-elastic-8.17",
            "Elastic Detection Rules v8.17.2: Expanded Coverage for BYOVD Kernel Abuse and Identity Device Code Phishing",
            "https://github.com/elastic/detection-rules/releases/tag/v8.17.2",
            "New SIEM and EDR detection rules for BYOVD driver loading, Entra ID device code phishing, and anomalous child processes spawned from edge appliance management daemons.",
            _hours_ago(10),
        ),

        # Cluster 8: GitLab SSRF (28h ago — shows up in 3-Day Trend & Weekly, outside Daily 24h)
        (
            "CERT-EU",
            "demo-certeu-gitlab-ssrf",
            "CERT-EU Advisory 2026-119: GitLab Webhook SSRF Vulnerability (CVE-2026-22105)",
            "https://cert.europa.eu/publications/security-advisories/2026-119/",
            "GitLab patched CVE-2026-22105, a medium-severity server-side request forgery (SSRF) bug in webhook validation affecting self-managed instances. No public exploitation observed.",
            _hours_ago(28),
        ),

        # Cluster 9: Palo Alto Expedition SQLi KEV (44-52h ago — appears in 3-Day Trend & Weekly, provides 24h comparison baseline)
        (
            "Palo Alto Networks Security Advisories",
            "demo-pan-2026-18442",
            "PAN-SA-2026-0018: Critical Unauthenticated SQL Injection in Expedition (CVE-2026-18442)",
            "https://security.paloaltonetworks.com/CVE-2026-18442",
            "Palo Alto Networks advises migrating off Expedition and applying immediate network restrictions for CVE-2026-18442, a pre-auth SQL injection vulnerability actively exploited to extract firewall credentials.",
            _hours_ago(48),
        ),
        (
            "CISA Known Exploited",
            "demo-kev-2026-18442",
            "CISA KEV: CVE-2026-18442 — Palo Alto Networks Expedition SQL Injection",
            "https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=CVE-2026-18442",
            "CISA added CVE-2026-18442 affecting Palo Alto Networks Expedition to KEV following confirmed active exploitation in the wild.",
            _hours_ago(44),
        ),

        # Cluster 10: Apache OFBiz Auth Bypass PoC (105h / ~4.4d ago — appears in Weekly Digest & prior-72h trend comparison!)
        (
            "SANS Internet Storm Center",
            "demo-sans-2026-17310",
            "ISC Diary: Active Scanning Observed for Apache OFBiz Auth Bypass CVE-2026-17310",
            "https://isc.sans.edu/diary/Apache+OFBiz+CVE-2026-17310/32410",
            "Honeypot sensors report mass scanning probing for CVE-2026-17310 authentication bypass in Apache OFBiz following public PoC exploit code release.",
            _hours_ago(105),
        ),

        # Cluster 11: Scattered Spider Cloud/IAM Helpdesk Social Engineering (126h / ~5.2d ago — appears in Weekly Digest & prior-72h baseline)
        (
            "Krebs on Security",
            "demo-krebs-scattered-spider-iam",
            "Scattered Spider Shifts to Cloud IAM Tenant Takeover via Help Desk Vishing Campaigns",
            "https://krebsonsecurity.com/2026/12/scattered-spider-cloud-iam-vishing/",
            "Enterprise identity teams report renewed Scattered Spider vishing campaigns targeting IT help desks to reset Okta and Entra ID MFA factors and escalate AWS IAM privileges (T1078.004, T1621).",
            _hours_ago(126),
        ),
    ]

    inserted = 0
    for src_hint, ext_id, title, url, summary, pub_iso in demo_articles:
        sid, cat = src_id(src_hint)
        entities = extract_entities(title, summary, url, source_category=cat)
        _, is_new = db.upsert_article(
            {
                "source_id": sid,
                "external_id": ext_id,
                "title": title,
                "url": url,
                "summary": summary,
                "published_at": pub_iso,
                "cves": entities.cves,
                "mitre_techniques": entities.mitre_techniques,
                "attack_vectors": entities.attack_vectors,
                "threat_actors": entities.threat_actors,
                "vendors": entities.vendors,
                "exploit_signals": entities.exploit_signals,
            }
        )
        if is_new:
            inserted += 1
        db.update_source_fetch_status(sid, status="ok", error=None)

    clusters_built = rebuild_clusters(db)
    rules_seeded = seed_starter_alert_rules(db)
    eval_res = evaluate_alert_rules(db, notify=False)

    # Seed realistic expiring IOCs (abuse.ch ThreatFox, URLhaus, MalwareBazaar, LOLDrivers)
    demo_iocs = [
        IOCCreate(
            ioc_type="ip",
            value="185.220.101.47",
            confidence=95,
            malware_family="RansomHub",
            threat_actor="RansomHub",
            attack_vector="Edge / VPN Appliance Exploit",
            mitre_techniques=["T1190", "T1071"],
            source_name="abuse.ch ThreatFox",
            reference_url="https://threatfox.abuse.ch/",
            tags=["threatfox", "cve-2026-21410", "c2", "fortinet"],
            first_seen_at=_hours_ago(4),
            ttl_days=7,
        ),
        IOCCreate(
            ioc_type="domain",
            value="cdn-telemetry-sync.top",
            confidence=90,
            malware_family="Lumma Stealer",
            threat_actor="Lumma Stealer",
            attack_vector="Phishing & Identity / AiTM",
            mitre_techniques=["T1071.001", "T1059.001"],
            source_name="abuse.ch ThreatFox",
            reference_url="https://threatfox.abuse.ch/",
            tags=["threatfox", "clickfix", "lumma", "c2"],
            first_seen_at=_hours_ago(8),
            ttl_days=30,
        ),
        IOCCreate(
            ioc_type="url",
            value="https://verify-captcha-fix.cfd/assets/update.ps1",
            confidence=88,
            malware_family="Lumma Stealer",
            threat_actor="Lumma Stealer",
            attack_vector="Phishing & Identity / AiTM",
            mitre_techniques=["T1204.001", "T1105"],
            source_name="abuse.ch URLhaus",
            reference_url="https://urlhaus.abuse.ch/",
            tags=["urlhaus", "clickfix", "powershell", "lumma"],
            first_seen_at=_hours_ago(6),
            ttl_days=14,
        ),
        IOCCreate(
            ioc_type="sha256",
            value="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            confidence=92,
            malware_family="BYOVD:rtcore64.sys",
            attack_vector="BYOVD & LOLBins Abuse",
            mitre_techniques=["T1068", "T1562.001"],
            source_name="LOLDrivers Vulnerable BYOVD Drivers",
            reference_url="https://www.loldrivers.io/",
            tags=["loldrivers", "byovd", "edr-killer", "vulnerable-driver"],
            first_seen_at=_hours_ago(18),
            ttl_days=180,
        ),
        IOCCreate(
            ioc_type="sha256",
            value="9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
            confidence=85,
            malware_family="Ivanti Python Webshell",
            attack_vector="Edge / VPN Appliance Exploit",
            mitre_techniques=["T1505.003", "T1190"],
            source_name="abuse.ch MalwareBazaar",
            reference_url="https://bazaar.abuse.ch/",
            tags=["malwarebazaar", "cve-2026-20988", "webshell", "ivanti"],
            first_seen_at=_hours_ago(11),
            ttl_days=30,
        ),
        IOCCreate(
            ioc_type="ip",
            value="91.215.85.142",
            confidence=85,
            malware_family="Salt Typhoon Edge Relay",
            threat_actor="Salt Typhoon",
            attack_vector="Edge / VPN Appliance Exploit",
            mitre_techniques=["T1090", "T1190"],
            source_name="abuse.ch ThreatFox",
            reference_url="https://threatfox.abuse.ch/",
            tags=["threatfox", "cve-2026-19804", "salt-typhoon", "cisco"],
            first_seen_at=_hours_ago(14),
            ttl_days=7,
        ),
        IOCCreate(
            ioc_type="domain",
            value="pypi-telemetry-metrics.xyz",
            confidence=80,
            malware_family="CI/CD Secret Stealer",
            attack_vector="Supply Chain Compromise",
            mitre_techniques=["T1195.002", "T1041"],
            source_name="abuse.ch ThreatFox",
            reference_url="https://threatfox.abuse.ch/",
            tags=["threatfox", "supply-chain", "npm", "pypi"],
            first_seen_at=_hours_ago(10),
            ttl_days=30,
        ),
        IOCCreate(
            ioc_type="sha256",
            value="4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a",
            confidence=82,
            malware_family="Lumma Stealer",
            threat_actor="Lumma Stealer",
            attack_vector="Phishing & Identity / AiTM",
            mitre_techniques=["T1555", "T1059.001"],
            source_name="abuse.ch MalwareBazaar",
            reference_url="https://bazaar.abuse.ch/",
            tags=["malwarebazaar", "lumma", "infostealer"],
            first_seen_at=_hours_ago(9),
            ttl_days=30,
        ),
        # Intentionally expired short-lived IOCs to demonstrate Pyramid of Pain TTL auto-expiry
        IOCCreate(
            ioc_type="ip",
            value="45.141.87.19",
            confidence=70,
            malware_family="Legacy Scanner Relay",
            attack_vector="C2 & Malware Tradecraft",
            source_name="abuse.ch ThreatFox",
            reference_url="https://threatfox.abuse.ch/",
            tags=["threatfox", "expired-demo", "ephemeral-ip"],
            first_seen_at=_hours_ago(24 * 12),
            ttl_days=7,
        ),
        IOCCreate(
            ioc_type="url",
            value="http://old-drop-node.biz/stage1.bin",
            confidence=60,
            malware_family="Legacy Loader",
            attack_vector="C2 & Malware Tradecraft",
            source_name="abuse.ch URLhaus",
            reference_url="https://urlhaus.abuse.ch/",
            tags=["urlhaus", "expired-demo"],
            first_seen_at=_hours_ago(24 * 20),
            ttl_days=14,
        ),
    ]
    for ioc in demo_iocs:
        db.upsert_ioc(ioc)

    # Seed realistic Ransomware Leak-Site Victims across sectors
    demo_victims = [
        RansomwareVictimCreate(
            victim_name="Meridian Cloud FinTech Corp",
            group_name="RansomHub",
            sector="Financial",
            country="US",
            website="meridianfintech.example",
            discovered_at=_hours_ago(5),
            source_url="https://www.ransomware.live/",
            description="Claimed 420 GB exfiltration following FortiOS SSL-VPN compromise; extortion countdown active.",
            tags=["ransomhub", "financial", "fortios"],
        ),
        RansomwareVictimCreate(
            victim_name="NorthStar Telecom Fiber Networks",
            group_name="Akira",
            sector="Telecommunications",
            country="US",
            website="northstartelecom.example",
            discovered_at=_hours_ago(11),
            source_url="https://www.ransomware.live/",
            description="Network operations and customer billing archives listed after edge VPN credential compromise.",
            tags=["akira", "telecom", "vpn"],
        ),
        RansomwareVictimCreate(
            victim_name="Helios Enterprise SaaS Holdings",
            group_name="Play",
            sector="Technology",
            country="GB",
            website="heliossaas.example",
            discovered_at=_hours_ago(19),
            source_url="https://www.ransomware.live/",
            description="SaaS provider listed after RMM tool (AnyDesk/ScreenConnect) lateral movement and BYOVD EDR tamper.",
            tags=["play", "technology", "saas", "rmm"],
        ),
        RansomwareVictimCreate(
            victim_name="Cascadia Regional Medical Center",
            group_name="RansomHub",
            sector="Healthcare",
            country="US",
            website="cascadiamed.example",
            discovered_at=_hours_ago(27),
            source_url="https://www.ransomware.live/",
            description="Healthcare network listed with 180 GB patient/administrative dataset claimed.",
            tags=["ransomhub", "healthcare"],
        ),
        RansomwareVictimCreate(
            victim_name="Vanguard Precision Robotics GmbH",
            group_name="Black Basta",
            sector="Manufacturing",
            country="DE",
            website="vanguardrobotics.example",
            discovered_at=_hours_ago(36),
            source_url="https://www.ransomware.live/",
            description="Industrial manufacturing CAD and ERP files claimed after email bombing + Teams vishing.",
            tags=["blackbasta", "manufacturing"],
        ),
        RansomwareVictimCreate(
            victim_name="ClearWater Regional Bank",
            group_name="Cl0p",
            sector="Financial",
            country="CA",
            website="clearwaterbank.example",
            discovered_at=_hours_ago(48),
            source_url="https://www.ransomware.live/",
            description="Listed in wave targeting internet-facing managed file transfer and edge appliances.",
            tags=["cl0p", "financial", "mft"],
        ),
    ]
    for victim in demo_victims:
        db.upsert_ransomware_victim(victim)

    # Seed sample IAB & Infostealer Domain-Mention Exposures (idempotent when table is empty)
    if not db.list_exposure_mentions(limit=5):
        demo_exposures = [
            ExposureMentionCreate(
                mention_type="infostealer_log",
                matched_domain="corp.example",
                source_name="Stealer Log Monitor (Sample)",
                actor_or_stealer="Lumma Stealer",
                access_type="3 corporate SSO & VPN session cookies",
                severity="critical",
                confidence=90,
                summary="Infostealer telemetry detected 3 compromised employee browser profiles containing active cookies for sso.corp.example and vpn.corp.example (ClickFix lure vector).",
                observed_at=_hours_ago(3),
                tags=["lumma", "sso-cookies", "corp.example"],
            ),
            ExposureMentionCreate(
                mention_type="iab_listing",
                matched_domain="corp.example",
                source_name="IAB Dark-Forum Intake (Sample)",
                actor_or_stealer="Initial Access Broker (UNC-IAB-412)",
                access_type="Citrix / FortiVPN Domain User Access ($3,500 asking)",
                severity="critical",
                confidence=82,
                summary="Underground forum post advertising corporate VPN access to a North American Technology/Financial firm matching corp.example revenue & tech stack profile.",
                observed_at=_hours_ago(14),
                tags=["iab", "vpn-access", "corp.example"],
            ),
            ExposureMentionCreate(
                mention_type="infostealer_log",
                matched_domain="dev.corp.example",
                source_name="Hudson Rock / Stealer Intake (Sample)",
                actor_or_stealer="RedLine / Vidar",
                access_type="1 contractor developer workstation log",
                severity="high",
                confidence=78,
                summary="Contractor machine infected via typosquatted npm package exposed GitHub and staging portal credentials for dev.corp.example.",
                observed_at=_hours_ago(32),
                tags=["infostealer", "contractor", "dev.corp.example"],
            ),
        ]
        for exp in demo_exposures:
            db.create_exposure_mention(exp)

    db.set_meta("last_ingest_at", utc_now_iso())
    return {
        "articles_seeded": inserted,
        "cves_seeded": len(demo_cves),
        "clusters_built": clusters_built,
        "alert_rules_seeded": rules_seeded,
        "alerts_triggered": eval_res.new_alerts,
        "iocs_seeded": len(demo_iocs),
        "victims_seeded": len(demo_victims),
    }

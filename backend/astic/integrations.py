from __future__ import annotations

import json
import os
import time
from typing import Any

import urllib3

from .auth import decrypt_secret, encrypt_secret
from .config import settings
from .database import Database, utc_now_iso
from .models import IntegrationOut, IntegrationTestResponse

INTEGRATION_PROVIDERS: list[dict[str, Any]] = [
    {
        "id": "vulncheck",
        "name": "VulnCheck Community",
        "category": "cve_enrichment",
        "requires_key": True,
        "env_var": "ASTIC_VULNCHECK_API_KEY",
        "alt_env_vars": ["VULNCHECK_API_KEY"],
        "github_secret": "ASTIC_VULNCHECK_API_KEY",
        "signup_url": "https://vulncheck.com/register",
        "docs_url": "https://docs.vulncheck.com/getting-started/api-tokens",
        "free_tier": "Free forever Community plan (up to 1,000 req/min)",
        "summary": "Adds VulnCheck KEV (~3x larger and faster than CISA KEV) plus real-world exploit/XDB tracking on CVE clusters.",
        "capabilities": [
            "VulnCheck KEV flag & early in-the-wild exploitation signals",
            "Exploit / XDB counts and verified weaponization references",
            "Initial Access Intelligence linkage on CVEs",
        ],
        "setup_steps": [
            "Create a free VulnCheck Community account at https://vulncheck.com/register.",
            "Sign in to the VulnCheck Console and open API Tokens (or Account Settings -> Tokens).",
            "Click Create Token, copy the generated Bearer token, and paste it below (or set ASTIC_VULNCHECK_API_KEY).",
            "For GitHub Actions / Pages forks: add ASTIC_VULNCHECK_API_KEY under Settings -> Secrets and variables -> Actions.",
        ],
    },
    {
        "id": "nvd",
        "name": "NIST NVD API v2",
        "category": "cve_enrichment",
        "requires_key": True,
        "env_var": "ASTIC_NVD_API_KEY",
        "alt_env_vars": ["NVD_API_KEY"],
        "github_secret": "ASTIC_NVD_API_KEY",
        "signup_url": "https://nvd.nist.gov/developers/request-an-api-key",
        "docs_url": "https://nvd.nist.gov/developers/start-here",
        "free_tier": "Free (raises rate limit from 5 to 50 requests per 30 seconds)",
        "summary": "Provides fast CVE metadata fallback and official CPE vendor/product strings that power exact Client Profile stack matching.",
        "capabilities": [
            "Official CPE 2.3 vendor/product extraction for Client Profile matching",
            "10x faster NVD API v2 lookup throughput (50 req / 30s)",
            "CVSS v3.1 / v4.0 fallback when CVE.org CNA records lack scores",
        ],
        "setup_steps": [
            "Visit https://nvd.nist.gov/developers/request-an-api-key and enter your email and organization name.",
            "Click the activation link NIST emails you (usually within 1-2 minutes) to reveal your UUID API key.",
            "Paste the key below (or export ASTIC_NVD_API_KEY in your environment) and click Test Connection.",
            "For GitHub Actions / Pages forks: add ASTIC_NVD_API_KEY to your repository Actions secrets.",
        ],
    },
    {
        "id": "greynoise",
        "name": "GreyNoise Community",
        "category": "ioc_enrichment",
        "requires_key": True,
        "env_var": "ASTIC_GREYNOISE_API_KEY",
        "alt_env_vars": ["GREYNOISE_API_KEY"],
        "github_secret": "ASTIC_GREYNOISE_API_KEY",
        "signup_url": "https://viz.greynoise.io/signup",
        "docs_url": "https://docs.greynoise.io/reference/get_v3-community-ip",
        "free_tier": "Free Community API (50 lookups/week; requires a work/business email domain)",
        "summary": "Classifies IP IOCs as RIOT (benign common service), opportunistic internet scanner noise, or malicious to eliminate false positives.",
        "capabilities": [
            "RIOT benign-service tagging (Cloudflare, Google, CDN false-positive killer)",
            "Internet mass-scanner noise vs. targeted attacker distinction",
            "Classification tags (benign / malicious / unknown) on IP IOCs",
        ],
        "setup_steps": [
            "Sign up at https://viz.greynoise.io/signup using a business/organization email (free webmail domains do not receive Community API keys).",
            "Log in to the GreyNoise Visualizer, open your Profile / Account menu, and select API Key.",
            "Copy your Community API key, paste it below (or set ASTIC_GREYNOISE_API_KEY), and click Test Connection.",
            "For GitHub Actions / Pages forks: add ASTIC_GREYNOISE_API_KEY to repository Actions secrets (ASTIC caches results to respect the weekly cap).",
        ],
    },
    {
        "id": "otx",
        "name": "AlienVault OTX (LevelBlue)",
        "category": "ioc_enrichment",
        "requires_key": True,
        "env_var": "ASTIC_OTX_API_KEY",
        "alt_env_vars": ["OTX_API_KEY"],
        "github_secret": "ASTIC_OTX_API_KEY",
        "signup_url": "https://otx.alienvault.com/",
        "docs_url": "https://otx.alienvault.com/api",
        "free_tier": "Free community threat exchange (unlimited indicator reputation lookups)",
        "summary": "Enriches IP, domain, and file-hash IOCs with community pulse counts, threat tags, and linked campaign context.",
        "capabilities": [
            "OTX Pulse counts and community sightings on IP, domain & hash IOCs",
            "Associated malware family and adversary tags from OTX pulses",
            "Works across all IOC types (IPv4, domain, SHA256/SHA1/MD5)",
        ],
        "setup_steps": [
            "Register a free account at https://otx.alienvault.com/.",
            "Sign in, click your avatar in the top-right corner, and open Settings.",
            "Copy your OTX Key from the API section and paste it below (or set ASTIC_OTX_API_KEY).",
            "For GitHub Actions / Pages forks: add ASTIC_OTX_API_KEY to repository Actions secrets.",
        ],
    },
    {
        "id": "abusech",
        "name": "abuse.ch Community API",
        "category": "ioc_feeds",
        "requires_key": True,
        "env_var": "ASTIC_ABUSECH_AUTH_KEY",
        "alt_env_vars": ["ABUSECH_AUTH_KEY"],
        "github_secret": "ASTIC_ABUSECH_AUTH_KEY",
        "signup_url": "https://auth.abuse.ch/",
        "docs_url": "https://threatfox.abuse.ch/api/",
        "free_tier": "Free Auth-Key via abuse.ch Authentication Portal",
        "summary": "Unlocks live ThreatFox C2 IOCs, URLhaus malicious URLs, and MalwareBazaar malware hashes. Saving a key auto-enables those 3 feeds.",
        "capabilities": [
            "ThreatFox Community API v1 (active C2 IPs, domains, URLs & hashes)",
            "URLhaus Community API v1 (active malware delivery URLs)",
            "MalwareBazaar Community API v1 (fresh malware sample hashes)",
        ],
        "setup_steps": [
            "Go to https://auth.abuse.ch/ and sign in with GitHub, X/Twitter, or Google.",
            "Open the Optional / Auth-Key tab in your abuse.ch profile and generate a free Auth-Key.",
            "Paste the Auth-Key below (or set ASTIC_ABUSECH_AUTH_KEY) — ASTIC automatically enables ThreatFox, URLhaus, and MalwareBazaar.",
            "For GitHub Actions / Pages forks: add ASTIC_ABUSECH_AUTH_KEY to repository Actions secrets.",
        ],
    },
    # Always-on Keyless Enrichers (status visibility + docs, no key needed)
    {
        "id": "cisa_ssvc",
        "name": "CISA SSVC (CVE.org ADP)",
        "category": "keyless_enrichment",
        "requires_key": False,
        "env_var": None,
        "alt_env_vars": [],
        "github_secret": None,
        "signup_url": "https://www.cisa.gov/stakeholder-specific-vulnerability-categorization-ssvc",
        "docs_url": "https://cveawg.mitre.org/",
        "free_tier": "Always free & keyless (included in CVE.org ADP payloads)",
        "summary": "Automatically parses CISA SSVC decisions (Exploitation, Automatable, Technical Impact) directly from CVE.org ADP records.",
        "capabilities": [
            "SSVC Exploitation status (active / poc / none)",
            "Automatable wormable/scriptable flag (yes / no)",
            "Technical Impact rating (total / partial) + CNA affected products",
        ],
        "setup_steps": [
            "No API key or signup required — enabled automatically on every CVE enrichment run.",
        ],
    },
    {
        "id": "shodan_internetdb",
        "name": "Shodan InternetDB",
        "category": "keyless_enrichment",
        "requires_key": False,
        "env_var": None,
        "alt_env_vars": [],
        "github_secret": None,
        "signup_url": "https://internetdb.shodan.io/",
        "docs_url": "https://internetdb.shodan.io/docs",
        "free_tier": "Always free & keyless for non-commercial / community lookups",
        "summary": "Automatically enriches IP IOCs with exposed ports, hostnames, CPEs, and known CVEs observed on that host.",
        "capabilities": [
            "Open TCP/UDP ports & hostnames per IP IOC",
            "Identified CPE software fingerprints and known host CVEs",
            "Zero authentication or rate-limit registration required",
        ],
        "setup_steps": [
            "No API key or signup required — runs automatically for newly ingested IP IOCs.",
        ],
    },
    {
        "id": "poc_nuclei_map",
        "name": "Nuclei & GitHub PoC CVE Mapper",
        "category": "keyless_enrichment",
        "requires_key": False,
        "env_var": None,
        "alt_env_vars": [],
        "github_secret": None,
        "signup_url": "https://github.com/projectdiscovery/nuclei-templates",
        "docs_url": "https://github.com/nomi-sec/PoC-in-GitHub",
        "free_tier": "Always free & keyless (public GitHub JSON indices)",
        "summary": "Maps CVEs directly to available ProjectDiscovery Nuclei detection templates and public PoC-in-GitHub repositories.",
        "capabilities": [
            "Flags CVEs that have ready-to-run Nuclei scanner templates",
            "Surfaces public GitHub PoC URLs to upgrade Exploit Maturity early",
            "Cached locally for 12 hours to stay fast in CI and local runs",
        ],
        "setup_steps": [
            "No API key or signup required — automatically refreshed during enrichment runs.",
        ],
    },
    {
        "id": "abuseipdb",
        "name": "AbuseIPDB",
        "category": "ioc_enrichment",
        "requires_key": True,
        "env_var": "ASTIC_ABUSEIPDB_API_KEY",
        "alt_env_vars": ["ABUSEIPDB_API_KEY"],
        "github_secret": "ASTIC_ABUSEIPDB_API_KEY",
        "signup_url": "https://www.abuseipdb.com/register",
        "docs_url": "https://docs.abuseipdb.com/",
        "free_tier": "Free Individual plan (1,000 IP checks/day, 100 block checks/day)",
        "summary": "Scores IP IOCs with crowd-reported abuse confidence (0-100%), report volume, ISP/hosting provider, Tor exit status, and usage type.",
        "capabilities": [
            "Abuse Confidence Score (0-100%) and total community report count",
            "ISP, domain, country, usage type (Data Center / Hosting / Residential)",
            "Whitelist and Tor exit flags with 24-hour SQLite caching",
        ],
        "setup_steps": [
            "Register a free account at https://www.abuseipdb.com/register (Individual / Free plan).",
            "Open Account -> API (https://www.abuseipdb.com/account/api) and click Create Key.",
            "Copy the generated API v2 key, paste it below (or set ASTIC_ABUSEIPDB_API_KEY), and click Test Connection.",
            "For GitHub Actions / Pages forks: add ASTIC_ABUSEIPDB_API_KEY under Settings -> Secrets and variables -> Actions.",
        ],
    },
    {
        "id": "crowdsec",
        "name": "CrowdSec CTI (Smoke API)",
        "category": "ioc_enrichment",
        "requires_key": True,
        "env_var": "ASTIC_CROWDSEC_API_KEY",
        "alt_env_vars": ["CROWDSEC_API_KEY"],
        "github_secret": "ASTIC_CROWDSEC_API_KEY",
        "signup_url": "https://app.crowdsec.net/signup",
        "docs_url": "https://docs.crowdsec.net/u/cti_api/getting_started/",
        "free_tier": "Free Community CTI plan (~50 IP lookups/day; priority-budgeted & cached 72h)",
        "summary": "Enriches highest-priority cluster-linked and corroborated IP IOCs with real-world attack behaviors, MITRE ATT&CK tags, and exploited CVEs.",
        "capabilities": [
            "Reputation verdict (malicious / suspicious / benign) + background noise score",
            "Real-world attack behaviors (http:exploit, ssh:bruteforce, cve probes) & CVEs",
            "MITRE ATT&CK techniques mapped automatically onto IP IOCs",
        ],
        "setup_steps": [
            "Create a free CrowdSec Console account at https://app.crowdsec.net/signup.",
            "Navigate to CTI -> API Keys in the left menu (or https://app.crowdsec.net/settings/api-keys).",
            "Click Create Key, copy your CTI Smoke API key, paste it below (or set ASTIC_CROWDSEC_API_KEY), and click Test Connection.",
            "ASTIC automatically spends this quota on cluster-linked and multi-source corroborated IPs first, caching hits for 72h.",
        ],
    },
    {
        "id": "malpedia",
        "name": "Malpedia API (Optional YARA)",
        "category": "malware_enrichment",
        "requires_key": True,
        "env_var": "ASTIC_MALPEDIA_API_KEY",
        "alt_env_vars": ["MALPEDIA_API_KEY"],
        "github_secret": "ASTIC_MALPEDIA_API_KEY",
        "signup_url": "https://malpedia.caad.fkie.fraunhofer.de/register",
        "docs_url": "https://malpedia.caad.fkie.fraunhofer.de/usage/api",
        "free_tier": "Optional vetted researcher key for direct YARA rules (core Malpedia encyclopedia is already keyless via MISP Galaxy)",
        "summary": "Adds optional authenticated Fraunhofer Malpedia API access for direct family YARA rule downloads on top of ASTIC's keyless MISP Galaxy baseline.",
        "capabilities": [
            "Direct Malpedia API key verification & TLP:WHITE/GREEN YARA rule links",
            "Complements keyless Malpedia MISP Galaxy aliases, actors & descriptions",
            "Completely optional — core Malpedia cards work without this key",
        ],
        "setup_steps": [
            "Request a vetted defender/researcher account at https://malpedia.caad.fkie.fraunhofer.de/register.",
            "Once approved, sign in to Malpedia and open your Profile / API Token settings.",
            "Copy your API token, paste it below (or set ASTIC_MALPEDIA_API_KEY), and click Test Connection.",
            "Note: if you do not have a vetted account, ASTIC still provides Malpedia family enrichment keylessly via MISP Galaxy.",
        ],
    },
    {
        "id": "malpedia_galaxy",
        "name": "Malpedia Encyclopedia (MISP Galaxy)",
        "category": "keyless_enrichment",
        "requires_key": False,
        "env_var": None,
        "alt_env_vars": [],
        "github_secret": None,
        "signup_url": "https://malpedia.caad.fkie.fraunhofer.de/",
        "docs_url": "https://github.com/MISP/misp-galaxy",
        "free_tier": "Always free & keyless (~3,500+ malware families synced from MISP Galaxy)",
        "summary": "Enriches clusters, IOCs, and the Adversary Malware Families tab with canonical family names, aliases, platforms, actor links, and references.",
        "capabilities": [
            "Canonical malware family naming (like ETDA Threat Group Cards for malware)",
            "Aliases, platform tags, linked threat actors & Malpedia detail links",
            "Synced every 24h from MISP/misp-galaxy with offline curated fallback",
        ],
        "setup_steps": [
            "No API key or signup required — enabled automatically during ingestion.",
        ],
    },
    {
        "id": "tranco_allowlist",
        "name": "Tranco Top-100K Benign Allowlist",
        "category": "keyless_enrichment",
        "requires_key": False,
        "env_var": None,
        "alt_env_vars": [],
        "github_secret": None,
        "signup_url": "https://tranco-list.eu/",
        "docs_url": "https://tranco-list.eu/methodology",
        "free_tier": "Always free & keyless (daily Tranco Top-100K + RFC bogon + vendor allowlist)",
        "summary": "Strict false-positive suppressor that drops benign bare domains, vendor docs, and bogon/DNS IPs while preserving explicit payload URLs on shared hosts.",
        "capabilities": [
            "Daily-cached Tranco Top-100K probable whitelist on bare domains",
            "Drops RFC1918, TEST-NET, bogon, public DNS IPs & filename lookalikes",
            "Powers strict gating for Blog IOC Auto-Extractor, DigitalSide & STIX imports",
        ],
        "setup_steps": [
            "No API key or signup required — refreshed every 24 hours automatically.",
        ],
    },
]

PROVIDERS_BY_ID: dict[str, dict[str, Any]] = {p["id"]: p for p in INTEGRATION_PROVIDERS}


def _meta_key_enc(provider_id: str) -> str:
    return f"integration_key_enc:{provider_id}"


def _meta_key_updated(provider_id: str) -> str:
    return f"integration_key_updated:{provider_id}"


def mask_api_key(raw: str | None) -> str | None:
    if not raw:
        return None
    s = raw.strip()
    if len(s) <= 8:
        return "•" * max(4, len(s))
    return f"{s[:4]}{'•' * min(12, len(s) - 8)}{s[-4:]}"


def _get_env_key(provider_id: str) -> str | None:
    spec = PROVIDERS_BY_ID.get(provider_id)
    if not spec or not spec.get("requires_key"):
        return None
    candidates = [spec.get("env_var"), *(spec.get("alt_env_vars") or [])]
    for env_name in candidates:
        if env_name:
            val = os.environ.get(env_name)
            if val and val.strip():
                return val.strip()
    attr_map = {
        "vulncheck": settings.vulncheck_api_key,
        "nvd": settings.nvd_api_key,
        "greynoise": settings.greynoise_api_key,
        "otx": settings.otx_api_key,
        "abusech": settings.abusech_auth_key,
        "abuseipdb": settings.abuseipdb_api_key,
        "crowdsec": settings.crowdsec_api_key,
        "malpedia": settings.malpedia_api_key,
    }
    fallback = attr_map.get(provider_id)
    return fallback.strip() if isinstance(fallback, str) and fallback.strip() else None


def get_integration_key_with_source(
    db: Database | None,
    provider_id: str,
) -> tuple[str | None, str]:
    """Return (plaintext_key, source) where source is 'ui', 'env', 'keyless', or 'none'."""
    spec = PROVIDERS_BY_ID.get(provider_id)
    if not spec:
        return None, "none"
    if not spec.get("requires_key"):
        return None, "keyless"

    if db is not None:
        enc = db.get_meta(_meta_key_enc(provider_id))
        if enc:
            try:
                plain = decrypt_secret(db, enc).strip()
                if plain:
                    return plain, "ui"
            except Exception:
                pass

    env_val = _get_env_key(provider_id)
    if env_val:
        return env_val, "env"
    return None, "none"


def get_integration_key(db: Database | None, provider_id: str) -> str | None:
    key, _ = get_integration_key_with_source(db, provider_id)
    return key


def save_integration_key(
    db: Database,
    provider_id: str,
    api_key: str | None,
) -> tuple[IntegrationOut, int]:
    """Store (encrypted) or clear an integration API key. Returns (IntegrationOut, unlocked_feeds)."""
    spec = PROVIDERS_BY_ID.get(provider_id)
    if not spec:
        raise ValueError(f"Unknown integration provider: {provider_id}")
    if not spec.get("requires_key"):
        raise ValueError(f"{spec['name']} is keyless and does not accept an API key.")

    cleaned = (api_key or "").strip()
    unlocked_feeds = 0
    if cleaned:
        enc = encrypt_secret(db, cleaned)
        db.set_meta(_meta_key_enc(provider_id), enc)
        db.set_meta(_meta_key_updated(provider_id), utc_now_iso())
        if provider_id == "abusech":
            unlocked_feeds = db.enable_sources_by_feed_types(
                ["threatfox_json", "urlhaus_json", "malwarebazaar_json"]
            )
    else:
        db.delete_meta(_meta_key_enc(provider_id))
        db.delete_meta(_meta_key_updated(provider_id))

    return get_integration_out(db, provider_id), unlocked_feeds


def get_integration_out(db: Database | None, provider_id: str) -> IntegrationOut:
    spec = PROVIDERS_BY_ID[provider_id]
    key, source = get_integration_key_with_source(db, provider_id)
    updated_at = db.get_meta(_meta_key_updated(provider_id)) if (db and source == "ui") else None
    configured = (not spec["requires_key"]) or bool(key)
    return IntegrationOut(
        id=spec["id"],
        name=spec["name"],
        category=spec["category"],
        requires_key=spec["requires_key"],
        configured=configured,
        key_source=source,
        masked_key=mask_api_key(key) if key else None,
        env_var=spec.get("env_var"),
        github_secret=spec.get("github_secret"),
        signup_url=spec["signup_url"],
        docs_url=spec["docs_url"],
        free_tier=spec["free_tier"],
        summary=spec["summary"],
        capabilities=list(spec["capabilities"]),
        setup_steps=list(spec["setup_steps"]),
        updated_at=updated_at,
    )


def list_integrations(db: Database | None) -> list[IntegrationOut]:
    return [get_integration_out(db, p["id"]) for p in INTEGRATION_PROVIDERS]


def list_public_integrations_metadata() -> list[dict[str, Any]]:
    """Return safe, secret-free provider metadata & setup guides for static GitHub Pages export."""
    out: list[dict[str, Any]] = []
    for p in INTEGRATION_PROVIDERS:
        out.append(
            {
                "id": p["id"],
                "name": p["name"],
                "category": p["category"],
                "requires_key": p["requires_key"],
                "configured": not p["requires_key"],
                "key_source": "keyless" if not p["requires_key"] else "none",
                "masked_key": None,
                "env_var": p.get("env_var"),
                "github_secret": p.get("github_secret"),
                "signup_url": p["signup_url"],
                "docs_url": p["docs_url"],
                "free_tier": p["free_tier"],
                "summary": p["summary"],
                "capabilities": list(p["capabilities"]),
                "setup_steps": list(p["setup_steps"]),
                "updated_at": None,
            }
        )
    return out


def test_integration_connection(
    db: Database,
    provider_id: str,
    override_key: str | None = None,
) -> IntegrationTestResponse:
    """Run a lightweight connectivity & authentication test against a provider API."""
    spec = PROVIDERS_BY_ID.get(provider_id)
    if not spec:
        return IntegrationTestResponse(
            ok=False,
            provider_id=provider_id,
            message=f"Unknown provider: {provider_id}",
        )

    key = (override_key or "").strip() or get_integration_key(db, provider_id)
    if spec["requires_key"] and not key:
        return IntegrationTestResponse(
            ok=False,
            provider_id=provider_id,
            message=f"No API key configured for {spec['name']}. Enter a key or set {spec['env_var']}.",
        )

    http = urllib3.PoolManager(
        timeout=urllib3.Timeout(connect=6.0, read=12.0),
        retries=False,
        headers={"User-Agent": settings.user_agent, "Accept": "application/json"},
    )
    started = time.perf_counter()
    try:
        if provider_id == "vulncheck":
            resp = http.request(
                "GET",
                "https://api.vulncheck.com/v3/index/vulncheck-kev?limit=1",
                headers={"Authorization": f"Bearer {key}", "Accept": "application/json"},
            )
            ok = resp.status == 200
            msg = "Authenticated with VulnCheck Community API (vulncheck-kev accessible)." if ok else f"VulnCheck returned HTTP {resp.status}."
        elif provider_id == "nvd":
            resp = http.request(
                "GET",
                "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2024-3094",
                headers={"apiKey": str(key), "Accept": "application/json"},
            )
            ok = resp.status == 200
            msg = "Authenticated with NIST NVD API v2." if ok else f"NVD API returned HTTP {resp.status}."
        elif provider_id == "greynoise":
            resp = http.request(
                "GET",
                "https://api.greynoise.io/v3/community/8.8.8.8",
                headers={"key": str(key), "Accept": "application/json"},
            )
            ok = resp.status in (200, 404)
            msg = "Authenticated with GreyNoise Community API." if ok else f"GreyNoise returned HTTP {resp.status}."
        elif provider_id == "otx":
            resp = http.request(
                "GET",
                "https://otx.alienvault.com/api/v1/user/me",
                headers={"X-OTX-API-KEY": str(key), "Accept": "application/json"},
            )
            ok = resp.status == 200
            if ok:
                data = json.loads(resp.data.decode("utf-8", errors="replace"))
                uname = data.get("username") or "verified user"
                msg = f"Authenticated with AlienVault OTX as {uname}."
            else:
                msg = f"AlienVault OTX returned HTTP {resp.status}."
        elif provider_id == "abusech":
            resp = http.request(
                "POST",
                "https://threatfox-api.abuse.ch/api/v1/",
                body=json.dumps({"query": "get_iocs", "days": 1}).encode("utf-8"),
                headers={"Auth-Key": str(key), "Content-Type": "application/json"},
            )
            ok = resp.status == 200
            if ok:
                data = json.loads(resp.data.decode("utf-8", errors="replace"))
                qstatus = str(data.get("query_status") or "")
                ok = qstatus in ("ok", "no_result")
                msg = f"Authenticated with abuse.ch Community API (status: {qstatus or 'ok'})." if ok else f"abuse.ch error: {qstatus}"
            else:
                msg = f"abuse.ch API returned HTTP {resp.status}."
        elif provider_id == "cisa_ssvc":
            resp = http.request("GET", "https://cveawg.mitre.org/api/cve/CVE-2024-3094")
            ok = resp.status == 200
            msg = "CVE.org CNA/ADP endpoint reachable (CISA SSVC active)." if ok else f"CVE.org returned HTTP {resp.status}."
        elif provider_id == "shodan_internetdb":
            resp = http.request("GET", "https://internetdb.shodan.io/8.8.8.8")
            ok = resp.status == 200
            msg = "Shodan InternetDB keyless API reachable." if ok else f"InternetDB returned HTTP {resp.status}."
        elif provider_id == "poc_nuclei_map":
            resp = http.request(
                "HEAD",
                "https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/cves.json",
            )
            ok = resp.status in (200, 302)
            msg = "Nuclei CVE template index reachable." if ok else f"Nuclei index returned HTTP {resp.status}."
        elif provider_id == "abuseipdb":
            resp = http.request(
                "GET",
                "https://api.abuseipdb.com/api/v2/check?ipAddress=8.8.8.8&maxAgeInDays=30",
                headers={"Key": str(key), "Accept": "application/json"},
            )
            ok = resp.status == 200
            msg = "Authenticated with AbuseIPDB API v2 (1,000 free checks/day)." if ok else f"AbuseIPDB returned HTTP {resp.status}."
        elif provider_id == "crowdsec":
            resp = http.request(
                "GET",
                "https://cti.api.crowdsec.net/v2/smoke/8.8.8.8",
                headers={"x-api-key": str(key), "Accept": "application/json"},
            )
            ok = resp.status in (200, 404)
            msg = "Authenticated with CrowdSec CTI Smoke API." if ok else f"CrowdSec CTI returned HTTP {resp.status}."
        elif provider_id == "malpedia":
            resp = http.request(
                "GET",
                "https://malpedia.caad.fkie.fraunhofer.de/api/check/apikey",
                headers={"Authorization": f"apitoken {key}", "Accept": "application/json"},
            )
            ok = resp.status == 200
            msg = "Authenticated with Fraunhofer Malpedia API (YARA access enabled)." if ok else f"Malpedia API returned HTTP {resp.status}."
        elif provider_id == "malpedia_galaxy":
            resp = http.request(
                "HEAD",
                "https://raw.githubusercontent.com/MISP/misp-galaxy/main/clusters/malpedia.json",
            )
            ok = resp.status in (200, 302)
            msg = "MISP Galaxy Malpedia catalog reachable (keyless)." if ok else f"MISP Galaxy returned HTTP {resp.status}."
        elif provider_id == "tranco_allowlist":
            resp = http.request("HEAD", "https://tranco-list.eu/top-1m.csv.zip")
            ok = resp.status in (200, 302)
            msg = "Tranco Top-100K allowlist reachable (keyless)." if ok else f"Tranco returned HTTP {resp.status}."
        else:
            return IntegrationTestResponse(ok=False, provider_id=provider_id, message="Unsupported provider.")

        latency_ms = int((time.perf_counter() - started) * 1000)
        return IntegrationTestResponse(
            ok=ok,
            provider_id=provider_id,
            status_code=resp.status,
            message=msg,
            latency_ms=latency_ms,
        )
    except Exception as exc:
        latency_ms = int((time.perf_counter() - started) * 1000)
        return IntegrationTestResponse(
            ok=False,
            provider_id=provider_id,
            message=f"Connection failed: {exc}",
            latency_ms=latency_ms,
        )

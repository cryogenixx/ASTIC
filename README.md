<p align="center">
  <img src="assets/astic-logo.png" alt="ASTIC Logo" width="180" />
</p>

# ASTIC — Cyber Threat Intelligence, Adversary & Hunt Aggregator

ASTIC aggregates **64 curated cybersecurity RSS/Atom/RDF/JSON/CSV/HTML/text/STIX/TAXII feeds** across vulnerabilities, Tier-1 vendor PSIRTs, adversary campaigns, ransomware leak sites, keyless consensus & active-exploiter lists, expiring IOCs, tradecraft, and detection rules:

- **CVE & KEV Releases** (CISA KEV Catalog, Zero Day Initiative Published Advisories)
- **Gov & CERT Bulletins** (CISA Advisories, UK NCSC, CERT-EU, JPCERT/CC)
- **Major Vendor, Cloud & Browser PSIRTs** (Microsoft MSRC, Cisco PSIRT, Fortinet FortiGuard, Palo Alto Networks, Ivanti, SonicWall, VMware/Broadcom VMSA, Okta, AWS Security Bulletins, Google Cloud Security Bulletins, Kubernetes Official CVE Feed, GitLab Security Releases, Chrome Security Releases, Apple Security Releases, Mozilla, Red Hat RHSA, Ubuntu USN)
- **Active Adversary Campaigns & Leak Sites** (CrowdStrike, Google Threat Intelligence / Mandiant, Unit 42, Cisco Talos, Check Point Research, Huntress, Ransomware.live — enriched with **MITRE ATT&CK**, **ETDA Threat Group Cards**, and the **Malpedia Malware Family Encyclopedia**)
- **Detection Content** (SigmaHQ, Elastic Detection Rules, Nuclei Templates, YARA-Forge, Neo23x0 Signature-Base)
- **Keyless Consensus & Active-Exploiter Pack + Short-Lived IOCs** (IPsum `≥3` consensus gate, HoneyLabs Active Exploiters 7d & Malware Infrastructure 14d, DigitalSide Malware IPs & Domains, abuse.ch Feodo Tracker & SSLBL, SANS ISC DShield Recommended Blocklist, Spamhaus DROP, Malware-Traffic-Analysis.net, LOLDrivers, LOLRMM, OpenPhish, Emerging Threats Compromised IPs, The DFIR Report, Red Canary, SANS ISC, plus optional `Auth-Key` feeds for abuse.ch ThreatFox, URLhaus, and MalwareBazaar)
- **Supply Chain & Security News** (JFrog Security Research, Datadog Security Labs, Snyk, Sonatype, GitHub Security Blog, Socket.dev, BleepingComputer, The Hacker News, Krebs on Security)

## Key Capabilities

1. **Hybrid Attack-Vector Clustering (`backend/astic/clustering.py`)**
   - **Stage 1 (Deterministic):** Correlates stories sharing CVE IDs or matching threat-actor / vendor + attack-vector pairs.
   - **Stage 2 (Local Semantic TF-IDF + Pyramid of Pain Boost):** Clusters multi-source reporting around the same attack vector (including RMM Tool Abuse and BYOVD/LOLBins) and prioritizes durable behavioral TTPs over ephemeral indicators.
   - **Stage 3 (Optional LLM Synthesis):** Set `ASTIC_LLM_API_KEY` (OpenAI-compatible) to synthesize executive cluster titles, summaries, and refined CQL hunts. Everything runs 100% locally without an API key by default.
2. **Vulnerability, Exploit & IP Reputation Scoring (`backend/astic/enrichment.py`)**
   - Live keyless enrichment from **CISA KEV**, **CISA SSVC**, **FIRST.org EPSS**, **CVE.org**, **Shodan InternetDB**, and **ProjectDiscovery Nuclei CVE mapping**.
   - Priority-budgeted IP enrichment (cluster-linked & corroborated IPs first, cached 24h/72h) supporting optional free-tier **AbuseIPDB** (1,000/day), **CrowdSec CTI Smoke API** (~50/day), **GreyNoise Community**, **AlienVault OTX**, **VulnCheck KEV**, and **NIST NVD API v2**.
   - Negation-aware **Exploit Maturity** (`Weaponized (CISA KEV)` → `Active Exploitation` → `PoC Observed` → `Unproven`) and composite **Priority Score (0–100)**.
3. **Adversary Activity Center & Malpedia Encyclopedia (`backend/astic/intel_feeds.py`, `backend/astic/malware_families.py`)**
   - **Org Watch Profile:** Configure your monitored domains, sectors, and peer keywords for live early-warning highlights.
   - **Ransomware Leak-Site Tracker:** Ingests Ransomware.live victim posts and flags sector/peer matches.
   - **IAB & Infostealer Domain Watch:** Track underground access listings and stealer-log domain mentions (with on-demand Hudson Rock Cavalier OSINT lookups and triage workflow).
   - **Tradecraft Trends:** Tracks RMM abuse (LOLRMM), BYOVD drivers (LOLDrivers), LOLBins, and stealer campaigns mapped to MITRE ATT&CK.
   - **Malpedia Malware Family Encyclopedia:** Keyless sync of `MISP/misp-galaxy` `malpedia.json` (~3.8 MB) with curated offline fallback and false-positive guards on ambiguous words; surfaces family profiles on Clusters, IOCs, and the **Malware Families** tab (optional `ASTIC_MALPEDIA_API_KEY` unlocks vetted YARA links).
4. **Benign Allowlist, Blog Defanged-IOC Auto-Extractor & Expiring IOCs (`backend/astic/allowlist.py`, `backend/astic/ioc_extractor.py`, `backend/astic/database.py`)**
   - Automatically filters bare domains and IPs against the **Tranco Top-100K** allowlist (cached 24h), bogon/RFC5737 ranges, filename lookalikes, and security vendor domains — while **preserving** explicit malicious payload URLs hosted on abused shared platforms (e.g., `raw.githubusercontent.com/...`, `discord.com/api/webhooks/...`).
   - High-trust research blogs tagged `extract-iocs` (11 defaults including DFIR Report, Unit 42, Mandiant, Talos, Malware-Traffic-Analysis.net) are scanned for defanged IOCs (preferring explicit IOC sections, capped per run) and linked directly to matching clusters.
   - Supports IP, CIDR, domain, URL, MD5, SHA1, SHA256, and JA3 TLS fingerprints with confidence scores, multi-feed **corroboration badges**, and automatic TTL expiration (IP 7d, URL 14d, Domain/CIDR/JA3/Hash 30d, BYOVD driver 180d).
5. **Full-Loop STIX 2.1, TAXII 2.1 & MISP 2.4+ Interoperability (`backend/astic/stix_taxii.py`, `backend/astic/misp_export.py`)**
   - Export Clusters, Digests, or Active IOCs as **STIX 2.1 JSON Bundles** (including `vulnerability`, `attack-pattern`, `threat-actor`, `malware`, `indicator`, `relationship`, `report`, and official TLP `marking-definition` objects) or **MISP 2.4+** JSON events.
   - Subscribe to **TAXII 2.1** collections (`taxii2` feed type with auto-discovery and optional encrypted credentials) and **STIX 2.1 JSON** feeds (`stix2_json`), or manually import STIX 2.1 bundles directly in the IOCs modal (strict-gated through the Tranco allowlist).
6. **Feed Quality & `tiq-test` Telemetry (`backend/astic/feed_quality.py`)**
   - Advisory **A–F quality grade** per source combining Reliability (40), Freshness (25), Multi-Feed Corroboration (20), and Signal-to-Noise Ratio (15). Empty `ok` Feodo Tracker datasets report `quiet` instead of errors; `>=3` consecutive failures cap at `F`.
   - Daily, 3-Day Trend, and Weekly digests include a **Feed Health & Staleness Watch** section highlighting failing or stale sources.
7. **Draft CrowdStrike LogScale CQL Hunts (`backend/astic/hunt_cql.py`)**
   - Generates tailored behavioral CrowdStrike LogScale CQL hunt packages (`DriverLoad`, `ProcessRollup2`, `NetworkConnectIP4`, IdP logs) paired with an active-only IOC sweep query for any cluster.
8. **Dual Signature Themes & Full Source CRUD**
   - Toggle between **High-Contrast CRT / 300ZX Digi-Dash Dark Mode** and **Glacial Light Grey + Icy Blue Light Mode**, and manage all 64+ feeds via CLI, REST API, or Web Dashboard.

## Quick Start

### 1. CLI, Scheduled Digests & Email Briefs

```bash
# Load realistic sample CTI stories, IOCs, and adversary telemetry (offline/demo)
./astic seed-demo

# Pull live RSS/JSON/TAXII/STIX feeds, enrich CVEs/IOCs, extract blog IOCs, and cluster stories
./astic ingest

# Daily Tactical Digest (24h), 3-Day Trend Report (72h), or Weekly Digest (7d)
./astic digest daily
./astic digest 3d
./astic digest weekly

# Export Markdown or email-ready HTML digests
./astic digest daily --format html --output daily-digest.html
./astic digest 3d --format markdown --output 3day-trend.md
./astic digest weekly --format html --output weekly-digest.html

# Send multipart HTML + Markdown email via SMTP (requires ASTIC_SMTP_HOST)
./astic email --cadence daily --to soc@example.com
./astic email --cadence 3d --to cti-team@example.com
./astic email --cadence weekly --to leadership@example.com

# Send top threats to Slack or Discord
./astic notify --cadence daily --webhook "https://hooks.slack.com/services/..." --min-score 60
```

### 2. Expiring IOCs & Draft CQL Hunts

```bash
# List active IOCs (add --include-expired to inspect auto-expired entries)
./astic iocs list
./astic iocs add --type ip --value 198.51.100.42 --family "RansomHub" --ttl-days 7
./astic iocs expire

# Generate a draft CrowdStrike LogScale CQL hunt package for any cluster ID
./astic hunt-cql 1
```

### 3. Manage Sources from CLI

```bash
./astic sources list
./astic sources test "https://www.bleepingcomputer.com/feed/"
./astic sources add --name "Recorded Future" --url "https://www.recordedfuture.com/feed" --category adversary_campaign --trust-weight 1.35
./astic sources update 5 --disable
./astic sources remove 5
```

### 4. Scheduled Background Polling, STIX 2.1 / MISP Export & Watchlist Alerts

```bash
# Poll only due feeds (honors each source's poll_interval_minutes) & evaluate watchlist rules
./astic poll-once

# Export STIX 2.1 JSON Bundles (clusters + Malpedia/ETDA/ATT&CK + active IOCs)
./astic export-stix --hours 72 --min-score 50 -o stix-bundle.json
./astic export-stix --cluster-id 1 --tlp tlp:amber -o cluster-1-stix.json
./astic export-stix --iocs-only -o active-iocs-stix.json

# Export MISP 2.4+ Core Format JSON (with active non-expired IOCs) or push to MISP server
./astic export-misp --hours 72 --min-score 50 -o misp-bundle.json
./astic export-misp --cluster-id 1 --tlp tlp:amber -o cluster-1-misp.json
./astic export-misp --kev-only --push

# Export an offline self-contained HTML snapshot + Markdown/HTML/MISP/STIX digests
./astic export-site --out _site

# Manage custom watchlist alerting rules
./astic alerts list-rules
./astic alerts add-rule --name "My Edge Stack" --vendors "Fortinet,Cisco" --min-cvss 8.0 --kev-only
./astic alerts evaluate
./astic alerts events --unread-only
./astic alerts ack --all
```

Ready-to-use `cron` and `systemd` timer templates are included under `deploy/` (`deploy/astic.cron`, `deploy/astic-poll.service`, `deploy/astic-poll.timer`), and a ready-to-copy environment template is provided in `.env.example`.

### 5. Setting Up Free-Tier API Keys (Self-Service UI, `.env`, or GitHub Actions)

ASTIC works **100% keyless out of the box** (including always-on keyless **Malpedia MISP Galaxy**, **Tranco Top-100K allowlist**, **CISA SSVC**, **Shodan InternetDB**, **ProjectDiscovery Nuclei CVE mapping**, **CISA KEV**, **FIRST EPSS**, and **ETDA Threat Group Cards**). To unlock deeper exploit, IP reputation, noise-filtering, CPE, and YARA telemetry, users can enter their own free-tier API keys right inside the web UI (**API Keys** button in the top bar — encrypted at rest in SQLite with Fernet + live **Test Connection**), via `.env`, or via GitHub Actions Secrets:

| Provider | Free Tier & Signal Added | Env Var / GitHub Secret | Signup Link |
| :--- | :--- | :--- | :--- |
| **AbuseIPDB v2** | Free (1,000 IP checks/day) — abuse confidence %, report count, ISP & country on active IPs | `ASTIC_ABUSEIPDB_API_KEY` | https://www.abuseipdb.com/account/api |
| **CrowdSec CTI Smoke** | Free (~50 IP checks/day) — real-world attack behaviors, background noise score & ATT&CK tags | `ASTIC_CROWDSEC_API_KEY` | https://app.crowdsec.net/settings/api-keys |
| **Malpedia (Optional)** | Free vetted researcher account — unlocks direct YARA rule links in Malpedia family cards | `ASTIC_MALPEDIA_API_KEY` | https://malpedia.caad.fkie.fraunhofer.de/ |
| **VulnCheck Community** | Free forever (1,000 req/min) — **VulnCheck KEV** (~3× larger/faster than CISA KEV) + XDB exploit counts | `ASTIC_VULNCHECK_API_KEY` | https://vulncheck.com/register |
| **NIST NVD API v2** | Free (50 req/30s) — authoritative **CPE 2.3** vendor/product matching for Client Profiles + CVSS fallback | `ASTIC_NVD_API_KEY` | https://nvd.nist.gov/developers/request-an-api-key |
| **GreyNoise Community** | Free (50 lookups/week; requires work/business email) — tags IP IOCs as **RIOT** (benign) / **noise** / **malicious** | `ASTIC_GREYNOISE_API_KEY` | https://viz.greynoise.io/signup |
| **AlienVault OTX (LevelBlue)** | Free unlimited — community **pulse counts** & malware/actor tags on IP, domain, and hash IOCs | `ASTIC_OTX_API_KEY` | https://otx.alienvault.com/ |
| **abuse.ch Community API** | Free Auth-Key — auto-enables **ThreatFox**, **URLhaus**, and **MalwareBazaar** IOC feeds | `ASTIC_ABUSECH_AUTH_KEY` | https://auth.abuse.ch/ |

#### Step-by-step setup for each free provider

1. **AbuseIPDB v2 (`ASTIC_ABUSEIPDB_API_KEY`)**
   - Create a free account at https://www.abuseipdb.com/register and verify your email.
   - Open **Account → API** (https://www.abuseipdb.com/account/api) and click **Create Key** (label it e.g. `ASTIC`).
   - Copy the generated key into ASTIC **API Keys → AbuseIPDB** (or set `ASTIC_ABUSEIPDB_API_KEY`) and click **Test**. ASTIC prioritizes cluster-linked & corroborated IPs and caches results for 24h to stay well inside 1,000 checks/day.
2. **CrowdSec CTI Smoke API (`ASTIC_CROWDSEC_API_KEY`)**
   - Sign up for a free CrowdSec Console account at https://app.crowdsec.net/.
   - Navigate to **Settings → API Keys** (https://app.crowdsec.net/settings/api-keys) → **CTI API Keys** → **Create**.
   - Copy the key (sent in the `x-api-key` header) into ASTIC **API Keys → CrowdSec CTI** (or set `ASTIC_CROWDSEC_API_KEY`) and click **Test**. ASTIC caches hits and 404 misses for 72h and caps lookups per run (default 10) to preserve the ~50/day free quota.
3. **Malpedia API — Optional (`ASTIC_MALPEDIA_API_KEY`)**
   - Malpedia family profiles work **keyless** out of the box via `MISP/misp-galaxy`. Only configure this key if you want vetted **YARA rule download links**.
   - Request a vetted defender/researcher account at https://malpedia.caad.fkie.fraunhofer.de/ (requires affiliation/manual approval).
   - Once approved, generate an API token in your profile settings and paste it into ASTIC **API Keys → Malpedia** (or set `ASTIC_MALPEDIA_API_KEY`).
4. **VulnCheck Community (`ASTIC_VULNCHECK_API_KEY`)**
   - Register a free Community account at https://vulncheck.com/register.
   - Sign in to the VulnCheck Console → **API Tokens** → **Create Token**.
   - Paste the Bearer token into ASTIC **API Keys → VulnCheck Community** (or set `ASTIC_VULNCHECK_API_KEY`) and click **Test**.
5. **NIST NVD API v2 (`ASTIC_NVD_API_KEY`)**
   - Request a free key at https://nvd.nist.gov/developers/request-an-api-key using your email and organization name.
   - Click the activation link NIST emails you (usually within 1–2 minutes) to reveal your UUID key.
   - Paste the key into ASTIC **API Keys → NIST NVD API v2** (or set `ASTIC_NVD_API_KEY`) and click **Test**.
6. **GreyNoise Community (`ASTIC_GREYNOISE_API_KEY`)**
   - Sign up at https://viz.greynoise.io/signup with a **business/organization email** *(free webmail domains like Gmail/ProtonMail do not receive Community API keys)*.
   - Open your GreyNoise Visualizer **Profile → API Key**, copy the key, and paste it into ASTIC **API Keys → GreyNoise Community** (or set `ASTIC_GREYNOISE_API_KEY`). ASTIC caches IP results for 72h and caps lookups per run to respect the 50/week cap.
7. **AlienVault OTX (`ASTIC_OTX_API_KEY`)**
   - Create a free account at https://otx.alienvault.com/.
   - Click your avatar → **Settings** → copy your **OTX Key**.
   - Paste it into ASTIC **API Keys → AlienVault OTX** (or set `ASTIC_OTX_API_KEY`) and click **Test**.
8. **abuse.ch Community API (`ASTIC_ABUSECH_AUTH_KEY`)**
   - Sign in at https://auth.abuse.ch/ (connect at least one backup login provider and click **Save profile**).
   - Under **Optional**, click **Generate Key** to create your personal `Auth-Key`.
   - Paste it into ASTIC **API Keys → abuse.ch Community API** (or set `ASTIC_ABUSECH_AUTH_KEY`) — ASTIC automatically enables **ThreatFox**, **URLhaus**, and **MalwareBazaar** via the `Auth-Key` header.

#### Where to put keys depending on deployment
- **Self-hosted / Local Web UI (Recommended):** Click **API Keys** in the top bar, paste your key, click **Save Key**, and click **Test**. Keys are encrypted at rest in SQLite and never exposed in static exports.
- **Self-hosted `.env` / CLI / `systemd`:**
  ```bash
  cp .env.example .env && chmod 600 .env
  # Fill in any ASTIC_*_API_KEY values you want (never commit .env)
  ./astic ingest
  ```
- **GitHub Actions & GitHub Pages forks:** Add any of the 8 secret names above under **Settings → Secrets and variables → Actions** in your repository. `.github/workflows/update-intelligence.yml` passes them automatically during the 6-hour scheduled refresh without ever committing keys to git or static JSON.

### 6. Multi-Client Organization Profiles & "Relevance to Us"

Use the **Client / Org Profile** switcher at the top of the dashboard to track broad cross-sector threats while scoring relevance for individual clients or environments:
- Define **Tech-Stack Vendors**, **Specific Products / CPE Keywords**, **Industry Sectors**, **Regions/Countries**, **Watched Domains**, and **Custom Keywords**.
- Global **Priority Score** stays intact; matching clusters gain a separate **Relevance Score (0–100)** + match-reason chips (`CPE/Product`, `Stack`, `Sector`, `Region`, `Domain`), with `Combined (Priority + Relevance)` and `Profile Relevance` sort modes plus a `Matches Profile Only` toggle.
- **OPSEC Guarantee:** On live self-hosted ASTIC, profiles live in SQLite (`/api/profiles`) and are **excluded** from static exports. On the public GitHub Pages demo, profiles live strictly in your browser's `localStorage` (with JSON Export/Import) and never touch GitHub.

### 7. GitHub Actions Automation & Live Demo (GitHub Pages)

- **Live Demo Site:** https://cryogenixx.github.io/ASTIC/ *(auto-refreshed every 6 hours from live feeds; edits to sources, IOCs, watchlists, and Client Profiles are saved locally in your browser sandbox)*
- **`.github/workflows/ci.yml` (`ASTIC CI`):** Verifies built-in UI JavaScript syntax, runs the Python unit test suite, and smoke-tests the static snapshot exporter on every push and PR.
- **`.github/workflows/update-intelligence.yml` (`Update Intelligence & Deploy GitHub Pages`):** Runs every 6 hours (`cron: "0 */6 * * *"`) or on manual dispatch, caches `data/astic.db` for 3-day/weekly trend continuity, ingests all 64 curated feeds (including the Tier-1 vendor/cloud/browser PSIRT pack and keyless consensus/active-exploiter pack), syncs Tranco Top-100K & Malpedia galaxy, extracts defanged IOCs from high-trust blogs, runs keyless + optional API-key enrichers, evaluates watchlist alerts, and deploys the updated demo snapshot (including STIX 2.1 & MISP bundles) to GitHub Pages.

### 8. Authentication, Per-User Sessions, TOTP MFA & Okta OIDC SSO

ASTIC protects all API and web routes with per-user `HttpOnly` sessions by default (`ASTIC_AUTH_ENABLED=true`):

- **First-time bootstrap:** Open the web UI (or run `./astic users create --email you@company.com --name "Your Name" --admin`) to create the initial Administrator account.
- **Per-user TOTP MFA:** Open **Account & Security → Profile & MFA** to enroll Okta Verify / Google Authenticator / 1Password (RFC 6238 TOTP with replay protection and 8 single-use backup recovery codes).
- **Per-user sessions & watchlists:** Inspect and revoke active device sessions under **Active Sessions**. Watchlist alert rules created by analysts are scoped privately to their account (admins can also manage shared org-wide rules).
- **Okta OIDC SSO (Authorization Code + PKCE S256 + RS256 JWKS verification):**
  1. In **Okta Admin Console**, create an **OIDC – Web Application** (or SPA with PKCE) with Authorization Code grant enabled.
  2. Add `<your-astic-url>/api/auth/okta/callback` as a **Sign-in redirect URI**.
  3. Configure Okta either in **Account & Security → Okta OIDC SSO** (as an Admin) or via the `ASTIC_OKTA_*` environment variables below.
  4. Optional: include a `groups` claim in your Okta Authorization Server and set `ASTIC_OKTA_ADMIN_GROUP` to automatically grant Administrator privileges on JIT login.

```bash
./astic users list
./astic users create --email soc@company.com --name "SOC Analyst"
./astic users reset-mfa --email soc@company.com
./astic users revoke-sessions --email soc@company.com
./astic users okta-status
```

### 9. Run the Web Dashboard

**Option A — Instant built-in UI (served directly by FastAPI, with automatic background polling & auth):**

```bash
./astic serve --port 8000
# Pass --no-scheduler to disable background polling; --no-auth for trusted local-only use
```

**Option B — React + TypeScript + Vite dev server:**

```bash
./astic serve --port 8000
# In another terminal:
cd frontend && npm install && npm run dev
```

## Optional Environment Variables

| Variable | Description | Default |
| :--- | :--- | :--- |
| `ASTIC_DB_PATH` | SQLite database file path | `./data/astic.db` |
| `ASTIC_AUTH_ENABLED` | Require user sign-in on API & web UI | `true` |
| `ASTIC_SECRET_KEY` | Encryption key for TOTP/Okta/API-key/TAXII secrets (auto-generated in DB if unset) | auto |
| `ASTIC_SESSION_TTL_HOURS` | Session cookie lifetime in hours | `24` |
| `ASTIC_COOKIE_SECURE` | Set `Secure` cookie flag (enable behind HTTPS) | `false` |
| `ASTIC_ALLOW_REGISTRATION` | Allow self-service analyst signup after admin bootstrap | `true` |
| `ASTIC_REQUIRE_MFA` | Recommend/prompt MFA setup immediately after sign-in | `false` |
| `ASTIC_OKTA_ISSUER` | Okta OIDC Issuer URL (e.g. `https://org.okta.com/oauth2/default`) | unset |
| `ASTIC_OKTA_CLIENT_ID` | Okta OIDC Application Client ID | unset |
| `ASTIC_OKTA_CLIENT_SECRET` | Optional Okta Client Secret (omit for PKCE public apps) | unset |
| `ASTIC_OKTA_REDIRECT_URI` | Callback URL (`<origin>/api/auth/okta/callback`) | auto |
| `ASTIC_OKTA_ADMIN_GROUP` | Okta group name mapped to ASTIC `admin` role | unset |
| `ASTIC_OKTA_ALLOWED_DOMAINS` | Comma-separated allowed email domains for Okta SSO | all |
| `ASTIC_OKTA_TRUST_IDP_MFA` | Honor Okta IdP MFA (`amr` claim) without re-prompting local TOTP | `true` |
| `ASTIC_POLLING_ENABLED` | Enable in-process background polling in `serve` | `true` |
| `ASTIC_POLLING_CHECK_INTERVAL_SECONDS` | Scheduler tick interval in seconds | `60` |
| `ASTIC_ABUSEIPDB_API_KEY` | Optional free AbuseIPDB v2 key (`https://www.abuseipdb.com/account/api`, 1,000/day) | unset |
| `ASTIC_CROWDSEC_API_KEY` | Optional free CrowdSec CTI Smoke key (`https://app.crowdsec.net/settings/api-keys`, ~50/day) | unset |
| `ASTIC_MALPEDIA_API_KEY` | Optional vetted Malpedia API token for YARA rule links | unset |
| `ASTIC_VULNCHECK_API_KEY` | Optional free VulnCheck Community token (`https://vulncheck.com/register`) | unset |
| `ASTIC_NVD_API_KEY` | Optional free NIST NVD API v2 key for fast CVSS & CPE extraction | unset |
| `ASTIC_GREYNOISE_API_KEY` | Optional free GreyNoise Community key for IP RIOT/noise filtering | unset |
| `ASTIC_OTX_API_KEY` | Optional free AlienVault OTX key for IOC pulse enrichment | unset |
| `ASTIC_ABUSECH_AUTH_KEY` | Optional free abuse.ch Community API Auth-Key (`https://auth.abuse.ch/`) — auto-enables ThreatFox, URLhaus & MalwareBazaar | unset |
| `ASTIC_LLM_API_KEY` | Optional OpenAI-compatible key for Stage-3 cluster synthesis | unset |
| `ASTIC_MISP_URL` / `ASTIC_MISP_API_KEY` | Optional MISP server URL & key for `--push` | unset |
| `ASTIC_SMTP_HOST` / `PORT` / `USER` / `PASSWORD` / `FROM` | Optional SMTP settings for digests & alert emails | unset |

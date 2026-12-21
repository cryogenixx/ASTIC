<p align="center">
  <img src="assets/astic-logo.png" alt="ASTIC Logo" width="180" />
</p>

# ASTIC — Cyber Threat Intelligence, Adversary & Hunt Aggregator

ASTIC aggregates **35 curated cybersecurity RSS/Atom/RDF/JSON/text feeds** across vulnerabilities, adversary campaigns, ransomware leak sites, expiring IOCs, tradecraft, and detection rules:

- **CVE & KEV Releases** (CISA KEV Catalog)
- **Gov & CERT Bulletins** (CISA Advisories, UK NCSC, CERT-EU, JPCERT/CC)
- **Major Vendor Advisories** (Microsoft MSRC, Cisco PSIRT, Fortinet FortiGuard, Palo Alto Networks)
- **Active Adversary Campaigns & Leak Sites** (CrowdStrike, Google Threat Intelligence / Mandiant, Unit 42, Cisco Talos, Huntress, Ransomware.live)
- **Detection Content** (SigmaHQ, Elastic Detection Rules, Nuclei Templates, YARA-Forge, Neo23x0 Signature-Base)
- **Tradecraft & Short-Lived IOCs** (LOLDrivers, LOLRMM, OpenPhish, Emerging Threats Compromised IPs, The DFIR Report, Red Canary, SANS ISC, plus optional `Auth-Key` feeds for abuse.ch ThreatFox, URLhaus, and MalwareBazaar)
- **Supply Chain & Security News** (GitHub Security Blog, Socket.dev, BleepingComputer, The Hacker News, Krebs on Security)

## Key Capabilities

1. **Hybrid Attack-Vector Clustering (`backend/astic/clustering.py`)**
   - **Stage 1 (Deterministic):** Correlates stories sharing CVE IDs or matching threat-actor / vendor + attack-vector pairs.
   - **Stage 2 (Local Semantic TF-IDF + Pyramid of Pain Boost):** Clusters multi-source reporting around the same attack vector (including RMM Tool Abuse and BYOVD/LOLBins) and prioritizes durable behavioral TTPs over ephemeral indicators.
   - **Stage 3 (Optional LLM Synthesis):** Set `ASTIC_LLM_API_KEY` (OpenAI-compatible) to synthesize executive cluster titles, summaries, and refined CQL hunts. Everything runs 100% locally without an API key by default.
2. **Vulnerability & Exploit Scoring (`backend/astic/enrichment.py`)**
   - Live enrichment from **CISA KEV**, **FIRST.org EPSS**, and **CVE.org** (plus optional NVD API v2 via `ASTIC_NVD_API_KEY`).
   - Negation-aware **Exploit Maturity** (`Weaponized (CISA KEV)` → `Active Exploitation` → `PoC Observed` → `Unproven`) and composite **Priority Score (0–100)**.
3. **Adversary Activity Center (`backend/astic/intel_feeds.py`)**
   - **Org Watch Profile:** Configure your monitored domains, sectors, and peer keywords for live early-warning highlights.
   - **Ransomware Leak-Site Tracker:** Ingests Ransomware.live victim posts and flags sector/peer matches.
   - **IAB & Infostealer Domain Watch:** Track underground access listings and stealer-log domain mentions (with on-demand Hudson Rock Cavalier OSINT lookups and triage workflow).
   - **Tradecraft Trends:** Tracks RMM abuse (LOLRMM), BYOVD drivers (LOLDrivers), LOLBins, and stealer campaigns mapped to MITRE ATT&CK.
4. **Expiring IOCs & Pyramid of Pain (`backend/astic/database.py`, `backend/astic/misp_export.py`)**
   - Ingests hashes, IPs, domains, and URLs from abuse.ch (ThreatFox, URLhaus, MalwareBazaar) and LOLDrivers with confidence scores, first-seen timestamps, and automatic TTL expiration (IP 7d, URL 14d, Domain/Hash 30d, BYOVD driver 180d).
   - Expired indicators are automatically excluded from **MISP 2.4+** exports and active IOC CQL sweeps.
5. **Draft CrowdStrike LogScale CQL Hunts (`backend/astic/hunt_cql.py`)**
   - Generates tailored behavioral CrowdStrike LogScale CQL hunt packages (`DriverLoad`, `ProcessRollup2`, `NetworkConnectIP4`, IdP logs) paired with an active-only IOC sweep query for any cluster.
6. **Dual Signature Themes & Full Source CRUD**
   - Toggle between **High-Contrast CRT / 300ZX Digi-Dash Dark Mode** and **Glacial Light Grey + Icy Blue Light Mode**, and manage all 33+ feeds via CLI, REST API, or Web Dashboard.

## Quick Start

### 1. CLI, Scheduled Digests & Email Briefs

```bash
# Load realistic sample CTI stories, IOCs, and adversary telemetry (offline/demo)
./astic seed-demo

# Pull live RSS/JSON feeds, enrich CVEs (KEV/EPSS/CVSS), ingest IOCs, and cluster stories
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

### 4. Scheduled Background Polling, MISP Export & Watchlist Alerts

```bash
# Poll only due feeds (honors each source's poll_interval_minutes) & evaluate watchlist rules
./astic poll-once

# Export MISP 2.4+ Core Format JSON (with active non-expired IOCs) or push to MISP server
./astic export-misp --hours 72 --min-score 50 -o misp-bundle.json
./astic export-misp --cluster-id 1 --tlp tlp:amber -o cluster-1-misp.json
./astic export-misp --kev-only --push

# Export an offline self-contained HTML snapshot + Markdown/HTML digests
./astic export-site --out _site

# Manage custom watchlist alerting rules
./astic alerts list-rules
./astic alerts add-rule --name "My Edge Stack" --vendors "Fortinet,Cisco" --min-cvss 8.0 --kev-only
./astic alerts evaluate
./astic alerts events --unread-only
./astic alerts ack --all
```

Ready-to-use `cron` and `systemd` timer templates are included under `deploy/` (`deploy/astic.cron`, `deploy/astic-poll.service`, `deploy/astic-poll.timer`), and a ready-to-copy environment template is provided in `.env.example`.

### 5. Setting Up abuse.ch Community API Feeds (`Auth-Key`)

abuse.ch retired its legacy keyless file exports (`HTTP 410 Gone`). All three abuse.ch feeds in ASTIC (**ThreatFox**, **URLhaus**, and **MalwareBazaar**) use the official **Community API v1** endpoints and share a single free **`Auth-Key`** sent strictly via the `Auth-Key` HTTP header (never embedded in feed URLs):

| Feed in ASTIC | Official API v1 Endpoint | Request Method | Default IOC TTL |
| :--- | :--- | :--- | :---: |
| `abuse.ch ThreatFox Recent IOCs` | `https://threatfox-api.abuse.ch/api/v1/` | `POST` JSON (`get_iocs`, last 3d) | 7d IP / 14d URL / 30d Domain & Hash |
| `abuse.ch URLhaus Malicious URLs` | `https://urlhaus-api.abuse.ch/v1/urls/recent/limit/100/` | `GET` | 14d URL |
| `abuse.ch MalwareBazaar Recent Hashes` | `https://mb-api.abuse.ch/api/v1/` | `POST` form (`get_recent`, 100) | 30d SHA256 |

> **Out-of-the-box behavior:** Without an `Auth-Key`, these three feeds stay disabled by default so keyless installs don't log `401`/`410` errors, while **OpenPhish**, **Emerging Threats Compromised IPs**, and **LOLDrivers** continue ingesting live expiring IOCs with zero keys required.

#### Step 1 — Generate your free abuse.ch Auth-Key
1. Sign in to the **abuse.ch Authentication Portal** at https://auth.abuse.ch/ (connect at least one backup login provider such as GitHub, Google, or LinkedIn and click **Save profile**).
2. Under the **Optional** section of your profile, click **Generate Key** to create your personal `Auth-Key`.
3. Review the [abuse.ch Fair Use Principles](https://abuse.ch/)—personal/non-commercial use is covered by the free Community Auth-Key; commercial or MSSP redistribution requires a Spamhaus/abuse.ch commercial subscription.

#### Step 2 — Configure `ASTIC_ABUSECH_AUTH_KEY`

- **Local / CLI:**
  ```bash
  export ASTIC_ABUSECH_AUTH_KEY="your-abusech-auth-key"
  ./astic ingest
  ```
- **Self-hosted VM (`systemd` / Lightsail / Linux server):**
  ```bash
  cp .env.example .env
  chmod 600 .env
  # Edit .env and set ASTIC_ABUSECH_AUTH_KEY=your-abusech-auth-key
  ```
  `deploy/astic-poll.service` automatically loads `.env` via `EnvironmentFile=-/home/antigravity/astic/.env`. Never commit `.env` (it is already ignored by `.gitignore`).
- **GitHub Actions & GitHub Pages demo:**
  1. Open your repository on GitHub → **Settings → Secrets and variables → Actions**.
  2. Click **New repository secret**, name it `ASTIC_ABUSECH_AUTH_KEY`, and paste your key.
  3. On the next scheduled 6-hour run (or manual **Run workflow** dispatch), `.github/workflows/update-intelligence.yml` automatically passes the secret and enables all three abuse.ch feeds.

#### Step 3 — Verify ingestion
```bash
# Test connectivity using the Auth-Key header
./astic sources test "https://threatfox-api.abuse.ch/api/v1/" --feed-type threatfox_json
./astic sources test "https://urlhaus-api.abuse.ch/v1/urls/recent/limit/100/" --feed-type urlhaus_json
./astic sources test "https://mb-api.abuse.ch/api/v1/" --feed-type malwarebazaar_json

# Auto-enable the 3 feeds (if previously disabled) and ingest live IOCs
PYTHONPATH=backend python3 -c "from astic.database import Database; Database().reset_default_sources()"
./astic ingest
./astic iocs list
```

### 6. GitHub Actions Automation & Live Demo (GitHub Pages)

- **Live Demo Site:** https://cryogenixx.github.io/ASTIC/ *(auto-refreshed every 6 hours from live feeds; edits to sources, IOCs, watchlists, and Org Watch Profile are saved locally in your browser sandbox)*
- **`.github/workflows/ci.yml` (`ASTIC CI`):** Verifies built-in UI JavaScript syntax, runs the Python unit test suite, and smoke-tests the static snapshot exporter on every push and PR.
- **`.github/workflows/update-intelligence.yml` (`Update Intelligence & Deploy GitHub Pages`):** Runs every 6 hours (`cron: "0 */6 * * *"`) or on manual dispatch, caches `data/astic.db` for 3-day/weekly trend continuity, ingests all 35 curated feeds (automatically enabling ThreatFox, URLhaus, and MalwareBazaar when `ASTIC_ABUSECH_AUTH_KEY` is set as a repository secret), evaluates watchlist alerts, posts a Top-5 threat summary, uploads `astic-digests` and `astic-snapshot` artifacts, and deploys the updated demo snapshot to GitHub Pages.

### 7. Authentication, Per-User Sessions, TOTP MFA & Okta OIDC SSO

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

### 8. Run the Web Dashboard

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
| `ASTIC_SECRET_KEY` | Encryption key for TOTP/Okta secrets (auto-generated in DB if unset) | auto |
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
| `ASTIC_NVD_API_KEY` | Optional NVD API v2 key for fallback CVSS lookups | unset |
| `ASTIC_ABUSECH_AUTH_KEY` | Optional free abuse.ch Community API Auth-Key (`https://auth.abuse.ch/`) — auto-enables ThreatFox, URLhaus & MalwareBazaar | unset |
| `ASTIC_LLM_API_KEY` | Optional OpenAI-compatible key for Stage-3 cluster synthesis | unset |
| `ASTIC_MISP_URL` / `ASTIC_MISP_API_KEY` | Optional MISP server URL & key for `--push` | unset |
| `ASTIC_SMTP_HOST` / `PORT` / `USER` / `PASSWORD` / `FROM` | Optional SMTP settings for digests & alert emails | unset |

<p align="center">
  <img src="assets/astic-logo.png" alt="ASTIC Logo" width="180" />
</p>

# ASTIC — Cyber Threat Intelligence & Vulnerability RSS Aggregator

ASTIC aggregates cybersecurity RSS/Atom/RDF feeds and CISA KEV JSON bulletins across:

- **CVE & KEV Releases** (CISA KEV Catalog)
- **Gov & CERT Bulletins** (CISA Advisories, UK NCSC, CERT-EU, JPCERT/CC)
- **Major Vendor Advisories** (Microsoft MSRC, Cisco PSIRT, Fortinet FortiGuard, Palo Alto Networks)
- **Active Adversary Campaigns** (Google Threat Intelligence / Mandiant, Unit 42, Huntress)
- **Detection Content** (SigmaHQ, Elastic Detection Rules, Nuclei Templates)
- **Supply Chain & OSS Security** (GitHub Security Blog, Socket.dev)
- **Tradecraft & News** (The DFIR Report, Red Canary, SANS ISC, BleepingComputer, The Hacker News, Krebs on Security)

## Key Capabilities

1. **Hybrid Story Clustering (`backend/astic/clustering.py`)**
   - **Stage 1 (Deterministic):** Correlates stories sharing CVE IDs or matching threat-actor / vendor + attack-vector pairs.
   - **Stage 2 (Local Semantic TF-IDF):** Clusters multi-source reporting about the same attack vector or supply-chain/tradecraft incident even before a CVE exists.
   - **Stage 3 (Optional LLM Synthesis):** Set `ASTIC_LLM_API_KEY` (OpenAI-compatible) to generate executive cluster titles & summaries automatically. Everything runs 100% locally without an API key by default.
2. **Vulnerability & Exploit Scoring (`backend/astic/enrichment.py`)**
   - Live enrichment from **CISA KEV**, **FIRST.org EPSS**, and **CVE.org** (plus optional NVD API v2 via `ASTIC_NVD_API_KEY`).
   - Derives **Exploit Maturity** (`Weaponized (CISA KEV)` → `Active Exploitation` → `PoC Observed` → `Unproven`) and a composite **Priority Score (0–100)**.
3. **Full Source Management (CRUD)**
   - Add, update, test, enable/disable, or remove RSS/Atom/RDF/CISA-KEV sources via the CLI, REST API, or Web Dashboard.
4. **CLI Briefings, Webhooks & Web Dashboard**
   - Terminal ANSI digest, Markdown report, JSON export, Slack/Discord webhooks, FastAPI built-in web UI, and Vite React/TypeScript frontend.

## Quick Start

### 1. CLI, Scheduled Digests & Email Briefs

```bash
# Load realistic sample CTI stories (useful offline or for first inspection)
./astic seed-demo

# Or pull live RSS feeds, enrich CVEs (KEV/EPSS/CVSS), and cluster stories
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

### 2. Manage Sources from CLI

```bash
./astic sources list
./astic sources test "https://www.bleepingcomputer.com/feed/"
./astic sources add --name "Recorded Future" --url "https://www.recordedfuture.com/feed" --category adversary_campaign --trust-weight 1.35
./astic sources update 5 --disable
./astic sources remove 5
```

### 3. Scheduled Background Polling, MISP Export & Watchlist Alerts

```bash
# Poll only due feeds (honors each source's poll_interval_minutes) & evaluate watchlist rules
./astic poll-once

# Export MISP 2.4+ Core Format JSON (single cluster or bulk bundle) or push to MISP server
./astic export-misp --hours 72 --min-score 50 -o misp-bundle.json
./astic export-misp --cluster-id 1 --tlp tlp:amber -o cluster-1-misp.json
./astic export-misp --kev-only --push

# Manage custom watchlist alerting rules
./astic alerts list-rules
./astic alerts add-rule --name "My Edge Stack" --vendors "Fortinet,Cisco" --min-cvss 8.0 --kev-only
./astic alerts evaluate
./astic alerts events --unread-only
./astic alerts ack --all
```

Ready-to-use `cron` and `systemd` timer templates are included under `deploy/` (`deploy/astic.cron`, `deploy/astic-poll.service`, `deploy/astic-poll.timer`).

### 4. Authentication, Per-User Sessions, TOTP MFA & Okta OIDC SSO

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

### 5. Run the Web Dashboard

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
| `ASTIC_LLM_API_KEY` | Optional OpenAI-compatible key for Stage-3 cluster synthesis | unset |
| `ASTIC_MISP_URL` / `ASTIC_MISP_API_KEY` | Optional MISP server URL & key for `--push` | unset |
| `ASTIC_SMTP_HOST` / `PORT` / `USER` / `PASSWORD` / `FROM` | Optional SMTP settings for digests & alert emails | unset |

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[2]


@dataclass
class Settings:
    """Runtime configuration loaded from environment variables (ASTIC_*)."""

    db_path: Path
    http_timeout: float = 15.0
    max_concurrent_fetches: int = 8
    max_items_per_feed: int = 40
    user_agent: str = "ASTIC/0.1 (+https://astic.local; CTI-Aggregator)"

    # Optional external API keys (all core features work without them)
    nvd_api_key: str | None = None
    abusech_auth_key: str | None = None
    vulncheck_api_key: str | None = None
    greynoise_api_key: str | None = None
    otx_api_key: str | None = None
    abuseipdb_api_key: str | None = None
    crowdsec_api_key: str | None = None
    malpedia_api_key: str | None = None
    llm_api_key: str | None = None
    llm_base_url: str = "https://api.openai.com/v1"
    llm_model: str = "gpt-4o-mini"

    # Clustering tuning
    tfidf_similarity_threshold: float = 0.28
    cluster_window_days: int = 14
    cve_cluster_year_gap: int = 1
    cve_max_age_years: int = 2

    # Optional SMTP settings for sending HTML/Markdown email digests
    smtp_host: str | None = None
    smtp_port: int = 587
    smtp_user: str | None = None
    smtp_password: str | None = None
    smtp_from: str = "astic@localhost"
    smtp_use_tls: bool = True

    # Background polling scheduler
    polling_enabled: bool = True
    polling_check_interval_seconds: int = 60

    # Optional MISP instance for direct event push
    misp_url: str | None = None
    misp_api_key: str | None = None
    misp_verify_ssl: bool = True

    # Authentication, sessions, MFA & Okta OIDC SSO
    auth_enabled: bool = True
    secret_key: str = ""
    session_ttl_hours: int = 24
    cookie_secure: bool = False
    allow_registration: bool = True
    require_mfa: bool = False

    okta_issuer: str | None = None
    okta_client_id: str | None = None
    okta_client_secret: str | None = None
    okta_redirect_uri: str | None = None
    okta_scopes: str = "openid profile email groups"
    okta_admin_group: str | None = None
    okta_allowed_domains: str = ""
    okta_trust_idp_mfa: bool = True

    @classmethod
    def from_env(cls) -> "Settings":
        db_env = os.environ.get("ASTIC_DB_PATH")
        db_path = Path(db_env) if db_env else (PROJECT_ROOT / "data" / "astic.db")
        return cls(
            db_path=db_path,
            http_timeout=float(os.environ.get("ASTIC_HTTP_TIMEOUT", "15.0")),
            max_concurrent_fetches=int(os.environ.get("ASTIC_MAX_CONCURRENT_FETCHES", "8")),
            max_items_per_feed=int(os.environ.get("ASTIC_MAX_ITEMS_PER_FEED", "40")),
            user_agent=os.environ.get(
                "ASTIC_USER_AGENT",
                "ASTIC/0.1 (+https://astic.local; CTI-Aggregator)",
            ),
            nvd_api_key=os.environ.get("ASTIC_NVD_API_KEY") or os.environ.get("NVD_API_KEY"),
            abusech_auth_key=os.environ.get("ASTIC_ABUSECH_AUTH_KEY") or os.environ.get("ABUSECH_AUTH_KEY"),
            vulncheck_api_key=os.environ.get("ASTIC_VULNCHECK_API_KEY") or os.environ.get("VULNCHECK_API_KEY"),
            greynoise_api_key=os.environ.get("ASTIC_GREYNOISE_API_KEY") or os.environ.get("GREYNOISE_API_KEY"),
            otx_api_key=os.environ.get("ASTIC_OTX_API_KEY") or os.environ.get("OTX_API_KEY"),
            abuseipdb_api_key=os.environ.get("ASTIC_ABUSEIPDB_API_KEY") or os.environ.get("ABUSEIPDB_API_KEY"),
            crowdsec_api_key=os.environ.get("ASTIC_CROWDSEC_API_KEY") or os.environ.get("CROWDSEC_API_KEY"),
            malpedia_api_key=os.environ.get("ASTIC_MALPEDIA_API_KEY") or os.environ.get("MALPEDIA_API_KEY"),
            llm_api_key=os.environ.get("ASTIC_LLM_API_KEY") or os.environ.get("OPENAI_API_KEY"),
            llm_base_url=os.environ.get("ASTIC_LLM_BASE_URL", "https://api.openai.com/v1"),
            llm_model=os.environ.get("ASTIC_LLM_MODEL", "gpt-4o-mini"),
            tfidf_similarity_threshold=float(os.environ.get("ASTIC_SIMILARITY_THRESHOLD", "0.28")),
            cluster_window_days=int(os.environ.get("ASTIC_CLUSTER_WINDOW_DAYS", "14")),
            cve_cluster_year_gap=max(0, int(os.environ.get("ASTIC_CVE_CLUSTER_YEAR_GAP", "1"))),
            cve_max_age_years=max(0, int(os.environ.get("ASTIC_CVE_MAX_AGE_YEARS", "2"))),
            smtp_host=os.environ.get("ASTIC_SMTP_HOST"),
            smtp_port=int(os.environ.get("ASTIC_SMTP_PORT", "587")),
            smtp_user=os.environ.get("ASTIC_SMTP_USER"),
            smtp_password=os.environ.get("ASTIC_SMTP_PASSWORD"),
            smtp_from=os.environ.get("ASTIC_SMTP_FROM", "astic@localhost"),
            smtp_use_tls=os.environ.get("ASTIC_SMTP_USE_TLS", "true").lower() != "false",
            polling_enabled=os.environ.get("ASTIC_POLLING_ENABLED", "true").lower() != "false",
            polling_check_interval_seconds=max(
                15, int(os.environ.get("ASTIC_POLLING_CHECK_INTERVAL_SECONDS", "60"))
            ),
            misp_url=os.environ.get("ASTIC_MISP_URL"),
            misp_api_key=os.environ.get("ASTIC_MISP_API_KEY"),
            misp_verify_ssl=os.environ.get("ASTIC_MISP_VERIFY_SSL", "true").lower() != "false",
            auth_enabled=os.environ.get("ASTIC_AUTH_ENABLED", "true").lower() != "false",
            secret_key=os.environ.get("ASTIC_SECRET_KEY", ""),
            session_ttl_hours=max(1, int(os.environ.get("ASTIC_SESSION_TTL_HOURS", "24"))),
            cookie_secure=os.environ.get("ASTIC_COOKIE_SECURE", "false").lower() == "true",
            allow_registration=os.environ.get("ASTIC_ALLOW_REGISTRATION", "true").lower() != "false",
            require_mfa=os.environ.get("ASTIC_REQUIRE_MFA", "false").lower() == "true",
            okta_issuer=os.environ.get("ASTIC_OKTA_ISSUER"),
            okta_client_id=os.environ.get("ASTIC_OKTA_CLIENT_ID"),
            okta_client_secret=os.environ.get("ASTIC_OKTA_CLIENT_SECRET"),
            okta_redirect_uri=os.environ.get("ASTIC_OKTA_REDIRECT_URI"),
            okta_scopes=os.environ.get("ASTIC_OKTA_SCOPES", "openid profile email groups"),
            okta_admin_group=os.environ.get("ASTIC_OKTA_ADMIN_GROUP"),
            okta_allowed_domains=os.environ.get("ASTIC_OKTA_ALLOWED_DOMAINS", ""),
            okta_trust_idp_mfa=os.environ.get("ASTIC_OKTA_TRUST_IDP_MFA", "true").lower() != "false",
        )


settings = Settings.from_env()

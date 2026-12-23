from __future__ import annotations

from typing import Any, Literal
from pydantic import BaseModel, Field, HttpUrl


SourceCategory = Literal[
    "cve_kev",
    "vendor_advisory",
    "adversary_campaign",
    "detection_content",
    "supply_chain",
    "gov_bulletin",
    "tradecraft",
    "news",
]

FeedType = Literal[
    "rss",
    "cisa_kev_json",
    "ransomware_live_json",
    "loldrivers_json",
    "lolrmm_json",
    "threatfox_json",
    "urlhaus_json",
    "malwarebazaar_json",
    "malwarebazaar_csv",
    "text_ip_list",
    "text_domain_list",
    "text_url_list",
    "ipsum_text",
    "honeylabs_json",
    "feodo_json",
    "sslbl_csv",
    "dshield_blocklist",
    "spamhaus_drop_json",
    "taxii2",
    "stix2_json",
    "k8s_cve_json",
    "apple_security_html",
    "broadcom_vmsa_json",
    "redhat_cvrf_json",
]

ExploitMaturity = Literal[
    "weaponized_kev",
    "active_exploitation",
    "poc_available",
    "unproven",
    "unknown",
]

SeverityTier = Literal["critical", "high", "medium", "low", "info"]

CATEGORY_LABELS: dict[str, str] = {
    "cve_kev": "CVE & KEV Releases",
    "vendor_advisory": "Vendor Advisories",
    "adversary_campaign": "Adversary Campaigns",
    "detection_content": "Detection Content",
    "supply_chain": "Supply Chain & OSS",
    "gov_bulletin": "Gov & CERT Bulletins",
    "tradecraft": "Tradecraft & Research",
    "news": "Cybersecurity News",
}

EXPLOIT_MATURITY_LABELS: dict[str, str] = {
    "weaponized_kev": "Weaponized (KEV)",
    "active_exploitation": "Active Exploitation",
    "poc_available": "PoC Observed",
    "unproven": "Unproven",
    "unknown": "Unknown",
}

EXPLOIT_MATURITY_RANK: dict[str, int] = {
    "weaponized_kev": 4,
    "active_exploitation": 3,
    "poc_available": 2,
    "unproven": 1,
    "unknown": 0,
}


class SourceQualityOut(BaseModel):
    grade: Literal["A", "B", "C", "D", "F"] = "B"
    score: float = 80.0
    freshness_status: str = "never_fetched"
    reliability_pct: float = 100.0
    consecutive_failures: int = 0
    corroboration_rate: float = 0.0
    corroborated_items: int = 0
    unique_only_items: int = 0
    noise_ratio: float = 0.0
    raw_items_seen: int = 0
    strict_gate_dropped: int = 0
    last_new_item_at: str | None = None
    notes: list[str] = Field(default_factory=list)


class SourceBase(BaseModel):
    name: str = Field(..., min_length=1, max_length=160)
    url: str = Field(..., min_length=8, max_length=1024)
    category: SourceCategory = "news"
    feed_type: FeedType = "rss"
    enabled: bool = True
    trust_weight: float = Field(default=1.0, ge=0.2, le=2.0)
    poll_interval_minutes: int = Field(default=60, ge=5, le=1440)
    tags: list[str] = Field(default_factory=list)
    taxii_collection_id: str | None = Field(default=None, max_length=256)
    auth_header_name: str | None = Field(default=None, max_length=128)


class SourceCreate(SourceBase):
    auth_secret: str | None = Field(default=None, max_length=512)


class SourceUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=160)
    url: str | None = Field(default=None, min_length=8, max_length=1024)
    category: SourceCategory | None = None
    feed_type: FeedType | None = None
    enabled: bool | None = None
    trust_weight: float | None = Field(default=None, ge=0.2, le=2.0)
    poll_interval_minutes: int | None = Field(default=None, ge=5, le=1440)
    tags: list[str] | None = None
    taxii_collection_id: str | None = Field(default=None, max_length=256)
    auth_header_name: str | None = Field(default=None, max_length=128)
    auth_secret: str | None = Field(default=None, max_length=512)


class SourceOut(SourceBase):
    id: int
    last_fetched_at: str | None = None
    last_status: str | None = None
    last_error: str | None = None
    article_count: int = 0
    has_auth: bool = False
    quality: SourceQualityOut | None = None
    created_at: str


class CveEnrichment(BaseModel):
    cve_id: str
    cvss_score: float | None = None
    cvss_version: str | None = None
    cvss_severity: str | None = None
    cvss_vector: str | None = None
    epss_score: float | None = None
    epss_percentile: float | None = None
    in_kev: bool = False
    kev_date_added: str | None = None
    kev_due_date: str | None = None
    kev_ransomware_use: str | None = None
    exploit_maturity: ExploitMaturity = "unknown"
    cwe_ids: list[str] = Field(default_factory=list)
    attack_vector: str | None = None
    vuln_name: str | None = None
    description: str | None = None
    poc_references: list[str] = Field(default_factory=list)
    ssvc_exploitation: str | None = None
    ssvc_automatable: str | None = None
    ssvc_technical_impact: str | None = None
    in_vulncheck_kev: bool = False
    vulncheck_xdb_count: int = 0
    has_nuclei_template: bool = False
    nuclei_template_url: str | None = None
    cpes: list[str] = Field(default_factory=list)
    affected_products: list[str] = Field(default_factory=list)
    updated_at: str | None = None


class ArticleOut(BaseModel):
    id: int
    source_id: int
    source_name: str
    source_category: SourceCategory
    title: str
    url: str
    summary: str
    published_at: str
    fetched_at: str
    cves: list[str] = Field(default_factory=list)
    mitre_techniques: list[str] = Field(default_factory=list)
    attack_vectors: list[str] = Field(default_factory=list)
    threat_actors: list[str] = Field(default_factory=list)
    malware_families: list[str] = Field(default_factory=list)
    vendors: list[str] = Field(default_factory=list)
    exploit_signals: list[str] = Field(default_factory=list)
    cluster_id: int | None = None


class MitreTechniqueOut(BaseModel):
    id: str
    name: str
    tactics: list[str] = Field(default_factory=list)
    url: str
    source: str = "explicit"


class ThreatActorProfileOut(BaseModel):
    name: str
    aliases: list[str] = Field(default_factory=list)
    country: str | None = None
    motivation: str | None = None
    first_seen: str | None = None
    target_sectors: list[str] = Field(default_factory=list)
    target_countries: list[str] = Field(default_factory=list)
    tools: list[str] = Field(default_factory=list)
    mitre_techniques: list[str] = Field(default_factory=list)
    description: str = ""
    etda_url: str
    source: str = "ETDA Threat Group Cards"


class MalwareFamilyProfileOut(BaseModel):
    name: str
    common_name: str
    aliases: list[str] = Field(default_factory=list)
    platform: str = "multi"
    actors: list[str] = Field(default_factory=list)
    description: str = ""
    references: list[str] = Field(default_factory=list)
    malpedia_url: str = ""
    yara_url: str | None = None
    source: str = "Malpedia (MISP Galaxy)"


class ClusterRelevanceOut(BaseModel):
    profile_id: int | None = None
    profile_name: str
    score: float = 0.0
    matched_reasons: list[str] = Field(default_factory=list)


class ClusterOut(BaseModel):
    id: int
    cluster_key: str
    title: str
    summary: str
    primary_attack_vector: str
    attack_vectors: list[str] = Field(default_factory=list)
    categories: list[SourceCategory] = Field(default_factory=list)
    cves: list[str] = Field(default_factory=list)
    cve_details: list[CveEnrichment] = Field(default_factory=list)
    mitre_techniques: list[str] = Field(default_factory=list)
    mitre_details: list[MitreTechniqueOut] = Field(default_factory=list)
    threat_actors: list[str] = Field(default_factory=list)
    actor_profiles: list[ThreatActorProfileOut] = Field(default_factory=list)
    malware_families: list[str] = Field(default_factory=list)
    malware_profiles: list[MalwareFamilyProfileOut] = Field(default_factory=list)
    vendors: list[str] = Field(default_factory=list)
    max_cvss: float | None = None
    max_epss: float | None = None
    has_kev: bool = False
    exploit_maturity: ExploitMaturity = "unknown"
    priority_score: float = 0.0
    severity_tier: SeverityTier = "info"
    article_count: int = 0
    source_count: int = 0
    clustering_method: str = "hybrid"
    first_seen: str
    last_seen: str
    articles: list[ArticleOut] = Field(default_factory=list)
    relevance: ClusterRelevanceOut | None = None


class FeedTestRequest(BaseModel):
    url: HttpUrl
    feed_type: FeedType = "rss"
    taxii_collection_id: str | None = None
    auth_header_name: str | None = None
    auth_secret: str | None = None


class FeedTestResponse(BaseModel):
    ok: bool
    title: str | None = None
    entry_count: int = 0
    sample_titles: list[str] = Field(default_factory=list)
    error: str | None = None


class IngestSourceResult(BaseModel):
    source_id: int
    source_name: str
    status: str
    new_articles: int = 0
    error: str | None = None


class IngestResult(BaseModel):
    sources_processed: int
    sources_succeeded: int
    sources_failed: int
    new_articles: int
    cves_enriched: int
    clusters_built: int
    duration_seconds: float
    details: list[IngestSourceResult] = Field(default_factory=list)


DigestCadence = Literal["daily", "trend_3d", "weekly", "custom"]

CADENCE_HOURS: dict[str, int] = {
    "daily": 24,
    "trend_3d": 72,
    "weekly": 168,
}

CADENCE_META: dict[str, dict[str, str]] = {
    "daily": {
        "title": "Daily Tactical Threat Digest",
        "window_label": "Last 24 Hours",
        "subtitle": "Immediate vulnerabilities, active exploitations, and critical advisories from the past 24 hours.",
    },
    "trend_3d": {
        "title": "3-Day Threat Trend Report",
        "window_label": "Last 72 Hours",
        "subtitle": "Momentum and velocity analysis tracking rising attack vectors, multi-source surges, and campaign shifts over 72 hours.",
    },
    "weekly": {
        "title": "Weekly Cyber Intelligence Digest",
        "window_label": "Last 7 Days",
        "subtitle": "Strategic 7-day executive rollup covering KEV additions, vendor advisories, adversary campaigns, supply chain alerts, and detection releases.",
    },
    "custom": {
        "title": "ASTIC Intelligence Briefing",
        "window_label": "Custom Window",
        "subtitle": "Prioritized cybersecurity intelligence summary for the selected lookback period.",
    },
}


class TrendItem(BaseModel):
    name: str
    current_count: int
    previous_count: int = 0
    delta: int = 0
    direction: Literal["new", "rising", "steady", "cooling"] = "steady"


class DigestAnalytics(BaseModel):
    cadence: DigestCadence = "trend_3d"
    title: str
    subtitle: str
    window_hours: int
    current_clusters: int
    previous_clusters: int
    cluster_delta: int
    current_articles: int
    previous_articles: int
    article_delta: int
    current_kev: int
    previous_kev: int
    kev_delta: int
    current_critical: int
    previous_critical: int
    critical_delta: int
    current_high: int
    avg_priority: float = 0.0
    max_cvss: float | None = None
    max_epss: float | None = None
    trending_vectors: list[TrendItem] = Field(default_factory=list)
    trending_categories: list[TrendItem] = Field(default_factory=list)
    trending_vendors: list[TrendItem] = Field(default_factory=list)
    trending_actors: list[TrendItem] = Field(default_factory=list)
    highlights: list[str] = Field(default_factory=list)
    unhealthy_sources: list[dict[str, Any]] = Field(default_factory=list)
    stale_sources: list[dict[str, Any]] = Field(default_factory=list)


class BriefingRequest(BaseModel):
    cadence: DigestCadence | None = None
    hours: int = Field(default=72, ge=1, le=720)
    min_score: float = Field(default=0.0, ge=0.0, le=100.0)
    limit: int = Field(default=15, ge=1, le=100)
    categories: list[SourceCategory] = Field(default_factory=list)
    kev_only: bool = False
    format: Literal["markdown", "html", "json"] = "markdown"


class BriefingOut(BaseModel):
    generated_at: str
    cadence: DigestCadence = "trend_3d"
    title: str = "ASTIC Intelligence Briefing"
    window_hours: int
    cluster_count: int
    kev_count: int
    critical_count: int
    format: Literal["markdown", "html", "json"] = "markdown"
    content: str
    html_content: str = ""
    analytics: DigestAnalytics | None = None
    clusters: list[ClusterOut] = Field(default_factory=list)


class AlertRuleBase(BaseModel):
    name: str = Field(..., min_length=1, max_length=160)
    description: str = Field(default="", max_length=500)
    enabled: bool = True
    keywords: list[str] = Field(default_factory=list)
    vendors: list[str] = Field(default_factory=list)
    attack_vectors: list[str] = Field(default_factory=list)
    categories: list[SourceCategory] = Field(default_factory=list)
    threat_actors: list[str] = Field(default_factory=list)
    exploit_maturities: list[ExploitMaturity] = Field(default_factory=list)
    min_priority: float | None = Field(default=None, ge=0.0, le=100.0)
    min_cvss: float | None = Field(default=None, ge=0.0, le=10.0)
    min_epss: float | None = Field(default=None, ge=0.0, le=1.0)
    kev_only: bool = False
    webhook_url: str | None = Field(default=None, max_length=1024)
    email_to: list[str] = Field(default_factory=list)


class AlertRuleCreate(AlertRuleBase):
    pass


class AlertRuleUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=160)
    description: str | None = Field(default=None, max_length=500)
    enabled: bool | None = None
    keywords: list[str] | None = None
    vendors: list[str] | None = None
    attack_vectors: list[str] | None = None
    categories: list[SourceCategory] | None = None
    threat_actors: list[str] | None = None
    exploit_maturities: list[ExploitMaturity] | None = None
    min_priority: float | None = Field(default=None, ge=0.0, le=100.0)
    min_cvss: float | None = Field(default=None, ge=0.0, le=10.0)
    min_epss: float | None = Field(default=None, ge=0.0, le=1.0)
    kev_only: bool | None = None
    webhook_url: str | None = None
    email_to: list[str] | None = None


class AlertRuleOut(AlertRuleBase):
    id: int
    owner_user_id: int | None = None
    is_shared: bool = True
    trigger_count: int = 0
    last_triggered_at: str | None = None
    created_at: str


class AlertEventOut(BaseModel):
    id: int
    rule_id: int
    rule_name: str
    cluster_id: int | None = None
    cluster_key: str
    cluster_title: str
    primary_attack_vector: str
    severity_tier: SeverityTier
    priority_score: float
    max_cvss: float | None = None
    max_epss: float | None = None
    has_kev: bool = False
    cves: list[str] = Field(default_factory=list)
    matched_reasons: list[str] = Field(default_factory=list)
    acknowledged: bool = False
    notified: bool = False
    created_at: str


class AlertEvalResult(BaseModel):
    rules_evaluated: int
    new_alerts: int
    notifications_sent: int
    events: list[AlertEventOut] = Field(default_factory=list)


class DueSourceInfo(BaseModel):
    source_id: int
    source_name: str
    poll_interval_minutes: int
    last_fetched_at: str | None = None
    due_now: bool = True
    minutes_until_due: int = 0


class SchedulerStatusOut(BaseModel):
    running: bool
    enabled: bool
    check_interval_seconds: int
    total_runs: int = 0
    last_tick_at: str | None = None
    last_poll_at: str | None = None
    last_poll_summary: str | None = None
    due_source_count: int = 0
    upcoming_sources: list[DueSourceInfo] = Field(default_factory=list)


class MispPushRequest(BaseModel):
    cluster_id: int | None = None
    hours: int = Field(default=72, ge=1, le=720)
    min_score: float = Field(default=0.0, ge=0.0, le=100.0)
    kev_only: bool = False
    tlp: Literal["tlp:clear", "tlp:green", "tlp:amber", "tlp:red"] = "tlp:clear"
    misp_url: str | None = None
    misp_api_key: str | None = None


class MispPushResult(BaseModel):
    ok: bool
    events_exported: int
    events_pushed: int
    message: str
    errors: list[str] = Field(default_factory=list)


# ---- Auth, Sessions, MFA & Okta OIDC ----

UserRole = Literal["admin", "analyst"]


class UserOut(BaseModel):
    id: int
    email: str
    display_name: str
    role: UserRole
    auth_provider: Literal["local", "okta"] = "local"
    mfa_enabled: bool = False
    is_active: bool = True
    created_at: str
    last_login_at: str | None = None


class SessionOut(BaseModel):
    id: int
    user_id: int
    auth_method: str
    mfa_verified: bool
    ip_address: str | None = None
    user_agent: str | None = None
    is_current: bool = False
    created_at: str
    last_seen_at: str
    expires_at: str


class AuthProvidersOut(BaseModel):
    auth_enabled: bool
    needs_bootstrap: bool
    allow_registration: bool
    require_mfa: bool
    okta_enabled: bool
    okta_issuer: str | None = None


class RegisterRequest(BaseModel):
    email: str = Field(..., min_length=5, max_length=254)
    display_name: str = Field(..., min_length=1, max_length=120)
    password: str = Field(..., min_length=10, max_length=128)


class LoginRequest(BaseModel):
    email: str = Field(..., min_length=3, max_length=254)
    password: str = Field(..., min_length=1, max_length=128)


class LoginResponse(BaseModel):
    status: Literal["authenticated", "mfa_required"]
    user: UserOut | None = None
    mfa_challenge_token: str | None = None
    mfa_setup_recommended: bool = False
    session: SessionOut | None = None


class MfaSetupResponse(BaseModel):
    secret: str
    otpauth_uri: str
    issuer: str
    account_name: str


class MfaVerifySetupRequest(BaseModel):
    code: str = Field(..., min_length=6, max_length=12)


class MfaVerifySetupResponse(BaseModel):
    mfa_enabled: bool
    recovery_codes: list[str]


class MfaLoginVerifyRequest(BaseModel):
    challenge_token: str = Field(..., min_length=10)
    code: str = Field(..., min_length=6, max_length=32)


class MfaDisableRequest(BaseModel):
    password: str | None = None
    code: str = Field(..., min_length=6, max_length=32)


class PasswordChangeRequest(BaseModel):
    current_password: str = Field(..., min_length=1)
    new_password: str = Field(..., min_length=10, max_length=128)


class OktaConfigOut(BaseModel):
    enabled: bool
    issuer: str | None = None
    client_id: str | None = None
    has_client_secret: bool = False
    redirect_uri: str | None = None
    scopes: str = "openid profile email groups"
    admin_group: str | None = None
    allowed_domains: list[str] = Field(default_factory=list)
    trust_idp_mfa: bool = True


class OktaConfigUpdate(BaseModel):
    issuer: str | None = None
    client_id: str | None = None
    client_secret: str | None = None
    redirect_uri: str | None = None
    scopes: str | None = None
    admin_group: str | None = None
    allowed_domains: list[str] | None = None
    trust_idp_mfa: bool | None = None


class OktaTestResponse(BaseModel):
    ok: bool
    issuer: str | None = None
    authorization_endpoint: str | None = None
    token_endpoint: str | None = None
    jwks_uri: str | None = None
    error: str | None = None


# ---- Expiring IOCs, Adversary Activity & Draft CQL Hunt Models ----

IOCType = Literal["sha256", "md5", "sha1", "ip", "cidr", "domain", "url", "ja3"]
IOCStatus = Literal["active", "expired", "revoked"]

# Pyramid of Pain default TTLs (short-lived ephemeral indicators decay fast)
IOC_DEFAULT_TTL_DAYS: dict[str, int] = {
    "ip": 7,
    "cidr": 14,
    "url": 14,
    "sha256": 30,
    "sha1": 30,
    "md5": 30,
    "domain": 30,
    "ja3": 30,
}

IOC_PYRAMID_LEVEL: dict[str, tuple[int, str]] = {
    "sha256": (1, "Hash Values (Trivial)"),
    "sha1": (1, "Hash Values (Trivial)"),
    "md5": (1, "Hash Values (Trivial)"),
    "ip": (2, "IP Addresses (Easy)"),
    "cidr": (2, "IP Ranges / CIDRs (Easy)"),
    "domain": (3, "Domain Names (Simple)"),
    "url": (3, "Network / URL Artifacts (Simple)"),
    "ja3": (4, "Network / Host Artifacts (Annoying)"),
}


class IOCCreate(BaseModel):
    ioc_type: IOCType
    value: str = Field(..., min_length=3, max_length=1024)
    confidence: int = Field(default=75, ge=0, le=100)
    malware_family: str | None = None
    threat_actor: str | None = None
    attack_vector: str | None = None
    mitre_techniques: list[str] = Field(default_factory=list)
    source_name: str = "Manual / Analyst"
    reference_url: str | None = None
    cluster_id: int | None = None
    tags: list[str] = Field(default_factory=list)
    first_seen_at: str | None = None
    ttl_days: int | None = Field(default=None, ge=1, le=365)
    expires_at: str | None = None


class IOCOut(BaseModel):
    id: int
    ioc_type: IOCType
    value: str
    confidence: int
    pyramid_level: int = 1
    pyramid_label: str = "Hash Values (Trivial)"
    malware_family: str | None = None
    threat_actor: str | None = None
    attack_vector: str | None = None
    mitre_techniques: list[str] = Field(default_factory=list)
    source_name: str
    corroborating_sources: list[str] = Field(default_factory=list)
    corroboration_count: int = 1
    reference_url: str | None = None
    cluster_id: int | None = None
    tags: list[str] = Field(default_factory=list)
    first_seen_at: str
    last_seen_at: str
    expires_at: str
    ttl_days: int
    status: IOCStatus = "active"
    is_expired: bool = False
    enrichment: dict[str, Any] = Field(default_factory=dict)


class StixImportRequest(BaseModel):
    bundle: dict[str, Any]
    source_name: str = Field(default="STIX 2.1 Import", min_length=1, max_length=160)


class StixImportResult(BaseModel):
    objects_parsed: int = 0
    iocs_imported: int = 0
    iocs_dropped_allowlist: int = 0
    actors_imported: int = 0
    malware_imported: int = 0
    cves_linked: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


class RansomwareVictimCreate(BaseModel):
    victim_name: str = Field(..., min_length=1, max_length=240)
    group_name: str = Field(..., min_length=1, max_length=120)
    sector: str = "Unknown"
    country: str | None = None
    website: str | None = None
    post_title: str | None = None
    discovered_at: str | None = None
    published_at: str | None = None
    source_url: str | None = None
    description: str = ""
    tags: list[str] = Field(default_factory=list)


class RansomwareVictimOut(RansomwareVictimCreate):
    id: int
    discovered_at: str
    matches_org_profile: bool = False


ExposureType = Literal["iab_listing", "infostealer_log"]
ExposureStatus = Literal["open", "investigating", "resolved"]


class ExposureMentionCreate(BaseModel):
    mention_type: ExposureType = "infostealer_log"
    matched_domain: str = Field(..., min_length=3, max_length=255)
    source_name: str = "Threat Intel Intake"
    actor_or_stealer: str | None = None
    access_type: str | None = None
    severity: SeverityTier = "high"
    confidence: int = Field(default=80, ge=0, le=100)
    summary: str = ""
    reference_url: str | None = None
    observed_at: str | None = None
    tags: list[str] = Field(default_factory=list)


class ExposureMentionOut(ExposureMentionCreate):
    id: int
    observed_at: str
    status: ExposureStatus = "open"


class OrgWatchProfileOut(BaseModel):
    org_domains: list[str] = Field(default_factory=list)
    sectors: list[str] = Field(default_factory=list)
    peer_keywords: list[str] = Field(default_factory=list)
    updated_at: str | None = None


class OrgWatchProfileUpdate(BaseModel):
    org_domains: list[str] | None = None
    sectors: list[str] | None = None
    peer_keywords: list[str] | None = None


class ClientProfileBase(BaseModel):
    name: str = Field(..., min_length=1, max_length=120)
    description: str = Field(default="", max_length=500)
    sectors: list[str] = Field(default_factory=list)
    countries: list[str] = Field(default_factory=list)
    vendors: list[str] = Field(default_factory=list)
    products: list[str] = Field(default_factory=list)
    domains: list[str] = Field(default_factory=list)
    keywords: list[str] = Field(default_factory=list)


class ClientProfileCreate(ClientProfileBase):
    pass


class ClientProfileUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=120)
    description: str | None = Field(default=None, max_length=500)
    sectors: list[str] | None = None
    countries: list[str] | None = None
    vendors: list[str] | None = None
    products: list[str] | None = None
    domains: list[str] | None = None
    keywords: list[str] | None = None


class ClientProfileOut(ClientProfileBase):
    id: int
    created_at: str
    updated_at: str


class IntegrationOut(BaseModel):
    id: str
    name: str
    category: str
    requires_key: bool = True
    configured: bool = False
    key_source: str = "none"
    masked_key: str | None = None
    env_var: str | None = None
    github_secret: str | None = None
    signup_url: str
    docs_url: str
    free_tier: str
    summary: str
    capabilities: list[str] = Field(default_factory=list)
    setup_steps: list[str] = Field(default_factory=list)
    updated_at: str | None = None


class IntegrationKeyUpdate(BaseModel):
    api_key: str | None = Field(default=None, max_length=512)


class IntegrationSaveResponse(BaseModel):
    integration: IntegrationOut
    unlocked_feeds: int = 0


class IntegrationTestRequest(BaseModel):
    api_key: str | None = Field(default=None, max_length=512)


class IntegrationTestResponse(BaseModel):
    ok: bool
    provider_id: str
    status_code: int | None = None
    message: str
    latency_ms: int | None = None


class CqlHuntOut(BaseModel):
    cluster_id: int
    cluster_title: str
    title: str
    hypothesis: str
    pyramid_focus: str
    data_sources: list[str] = Field(default_factory=list)
    mitre_techniques: list[str] = Field(default_factory=list)
    cves: list[str] = Field(default_factory=list)
    active_ioc_count: int = 0
    cql_query: str
    ioc_sweep_cql: str | None = None
    tuning_notes: list[str] = Field(default_factory=list)
    generated_by: Literal["deterministic_template", "llm_refined"] = "deterministic_template"
    generated_at: str


class StatsOut(BaseModel):
    total_sources: int
    enabled_sources: int
    total_articles: int
    total_clusters: int
    total_cves: int
    kev_clusters: int
    critical_clusters: int
    high_clusters: int
    alert_rules_count: int = 0
    unacknowledged_alerts: int = 0
    active_iocs_count: int = 0
    expired_iocs_count: int = 0
    ransomware_victims_count: int = 0
    open_exposures_count: int = 0
    by_category: dict[str, int] = Field(default_factory=dict)
    by_attack_vector: dict[str, int] = Field(default_factory=dict)
    last_ingest_at: str | None = None

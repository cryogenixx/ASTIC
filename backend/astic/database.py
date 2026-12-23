from __future__ import annotations

import json
import re
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from .config import settings
from .default_feeds import DEFAULT_FEEDS
from .models import (
    AlertEventOut,
    AlertRuleCreate,
    AlertRuleOut,
    AlertRuleUpdate,
    ArticleOut,
    ClientProfileCreate,
    ClientProfileOut,
    ClientProfileUpdate,
    ClusterOut,
    CveEnrichment,
    ExposureMentionCreate,
    ExposureMentionOut,
    IOCCreate,
    IOCOut,
    IOC_DEFAULT_TTL_DAYS,
    IOC_PYRAMID_LEVEL,
    MalwareFamilyProfileOut,
    MitreTechniqueOut,
    OrgWatchProfileOut,
    OrgWatchProfileUpdate,
    RansomwareVictimCreate,
    RansomwareVictimOut,
    SessionOut,
    SourceCreate,
    SourceOut,
    SourceUpdate,
    StatsOut,
    ThreatActorProfileOut,
    UserOut,
)

TRACKING_QUERY_PREFIXES = ("utm_", "mc_", "fbclid", "gclid", "msclkid", "ref", "source", "ocid", "mkt_tok")


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def normalize_article_title(title: str | None) -> str:
    return re.sub(r"\s+", " ", (title or "")).strip().lower()


def canonicalize_article_url(url: str | None) -> str:
    """Normalize article URL by lowercasing scheme/host and stripping fragments & tracking query params."""
    raw = (url or "").strip()
    if not raw:
        return ""
    try:
        parsed = urlparse(raw)
        if not parsed.scheme or not parsed.netloc:
            return raw.rstrip("/").lower()
        clean_params = [
            (k, v)
            for k, v in parse_qsl(parsed.query, keep_blank_values=False)
            if not any(k.lower().startswith(p) for p in TRACKING_QUERY_PREFIXES)
        ]
        clean_path = parsed.path.rstrip("/") or "/"
        return urlunparse(
            (
                parsed.scheme.lower(),
                parsed.netloc.lower(),
                clean_path,
                "",
                urlencode(clean_params),
                "",
            )
        )
    except Exception:
        return raw.rstrip("/").lower()


SCHEMA_SQL = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'analyst',
    auth_provider TEXT NOT NULL DEFAULT 'local',
    okta_sub TEXT UNIQUE,
    password_hash TEXT,
    mfa_enabled INTEGER NOT NULL DEFAULT 0,
    mfa_secret_enc TEXT,
    mfa_pending_secret_enc TEXT,
    mfa_last_step INTEGER,
    recovery_codes_json TEXT NOT NULL DEFAULT '[]',
    is_active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    last_login_at TEXT
);

CREATE TABLE IF NOT EXISTS user_sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    auth_method TEXT NOT NULL DEFAULT 'password',
    mfa_verified INTEGER NOT NULL DEFAULT 0,
    ip_address TEXT,
    user_agent TEXT,
    created_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0,
    FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS mfa_challenges (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    auth_method TEXT NOT NULL DEFAULT 'password',
    ip_address TEXT,
    user_agent TEXT,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    used INTEGER NOT NULL DEFAULT 0,
    FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS oauth_states (
    state_hash TEXT PRIMARY KEY,
    nonce TEXT NOT NULL,
    code_verifier TEXT NOT NULL,
    redirect_uri TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    used INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS sources (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    url TEXT NOT NULL UNIQUE,
    category TEXT NOT NULL DEFAULT 'news',
    feed_type TEXT NOT NULL DEFAULT 'rss',
    enabled INTEGER NOT NULL DEFAULT 1,
    trust_weight REAL NOT NULL DEFAULT 1.0,
    poll_interval_minutes INTEGER NOT NULL DEFAULT 60,
    tags_json TEXT NOT NULL DEFAULT '[]',
    last_fetched_at TEXT,
    last_status TEXT,
    last_error TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS cves (
    cve_id TEXT PRIMARY KEY,
    cvss_score REAL,
    cvss_version TEXT,
    cvss_severity TEXT,
    cvss_vector TEXT,
    epss_score REAL,
    epss_percentile REAL,
    in_kev INTEGER NOT NULL DEFAULT 0,
    kev_date_added TEXT,
    kev_due_date TEXT,
    kev_ransomware_use TEXT,
    exploit_maturity TEXT NOT NULL DEFAULT 'unknown',
    cwe_ids_json TEXT NOT NULL DEFAULT '[]',
    attack_vector TEXT,
    vuln_name TEXT,
    description TEXT,
    poc_references_json TEXT NOT NULL DEFAULT '[]',
    ssvc_exploitation TEXT,
    ssvc_automatable TEXT,
    ssvc_technical_impact TEXT,
    in_vulncheck_kev INTEGER NOT NULL DEFAULT 0,
    vulncheck_xdb_count INTEGER NOT NULL DEFAULT 0,
    has_nuclei_template INTEGER NOT NULL DEFAULT 0,
    nuclei_template_url TEXT,
    cpes_json TEXT NOT NULL DEFAULT '[]',
    affected_products_json TEXT NOT NULL DEFAULT '[]',
    updated_at TEXT
);

CREATE TABLE IF NOT EXISTS clusters (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    cluster_key TEXT NOT NULL UNIQUE,
    title TEXT NOT NULL,
    summary TEXT NOT NULL,
    primary_attack_vector TEXT NOT NULL,
    attack_vectors_json TEXT NOT NULL DEFAULT '[]',
    categories_json TEXT NOT NULL DEFAULT '[]',
    cves_json TEXT NOT NULL DEFAULT '[]',
    mitre_techniques_json TEXT NOT NULL DEFAULT '[]',
    threat_actors_json TEXT NOT NULL DEFAULT '[]',
    vendors_json TEXT NOT NULL DEFAULT '[]',
    max_cvss REAL,
    max_epss REAL,
    has_kev INTEGER NOT NULL DEFAULT 0,
    exploit_maturity TEXT NOT NULL DEFAULT 'unknown',
    priority_score REAL NOT NULL DEFAULT 0.0,
    severity_tier TEXT NOT NULL DEFAULT 'info',
    article_count INTEGER NOT NULL DEFAULT 0,
    source_count INTEGER NOT NULL DEFAULT 0,
    clustering_method TEXT NOT NULL DEFAULT 'hybrid',
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS articles (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source_id INTEGER NOT NULL,
    external_id TEXT NOT NULL,
    title TEXT NOT NULL,
    url TEXT NOT NULL,
    summary TEXT NOT NULL DEFAULT '',
    published_at TEXT NOT NULL,
    fetched_at TEXT NOT NULL,
    cves_json TEXT NOT NULL DEFAULT '[]',
    mitre_techniques_json TEXT NOT NULL DEFAULT '[]',
    attack_vectors_json TEXT NOT NULL DEFAULT '[]',
    threat_actors_json TEXT NOT NULL DEFAULT '[]',
    vendors_json TEXT NOT NULL DEFAULT '[]',
    exploit_signals_json TEXT NOT NULL DEFAULT '[]',
    cluster_id INTEGER,
    UNIQUE(source_id, external_id),
    FOREIGN KEY(source_id) REFERENCES sources(id) ON DELETE CASCADE,
    FOREIGN KEY(cluster_id) REFERENCES clusters(id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS cluster_articles (
    cluster_id INTEGER NOT NULL,
    article_id INTEGER NOT NULL,
    PRIMARY KEY (cluster_id, article_id),
    FOREIGN KEY(cluster_id) REFERENCES clusters(id) ON DELETE CASCADE,
    FOREIGN KEY(article_id) REFERENCES articles(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_cluster_articles_article ON cluster_articles(article_id);

CREATE TABLE IF NOT EXISTS alert_rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    owner_user_id INTEGER,
    name TEXT NOT NULL UNIQUE,
    description TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    keywords_json TEXT NOT NULL DEFAULT '[]',
    vendors_json TEXT NOT NULL DEFAULT '[]',
    attack_vectors_json TEXT NOT NULL DEFAULT '[]',
    categories_json TEXT NOT NULL DEFAULT '[]',
    threat_actors_json TEXT NOT NULL DEFAULT '[]',
    exploit_maturities_json TEXT NOT NULL DEFAULT '[]',
    min_priority REAL,
    min_cvss REAL,
    min_epss REAL,
    kev_only INTEGER NOT NULL DEFAULT 0,
    webhook_url TEXT,
    email_to_json TEXT NOT NULL DEFAULT '[]',
    trigger_count INTEGER NOT NULL DEFAULT 0,
    last_triggered_at TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY(owner_user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS alert_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    rule_id INTEGER NOT NULL,
    cluster_id INTEGER,
    cluster_key TEXT NOT NULL,
    cluster_title TEXT NOT NULL,
    primary_attack_vector TEXT NOT NULL,
    severity_tier TEXT NOT NULL,
    priority_score REAL NOT NULL,
    max_cvss REAL,
    max_epss REAL,
    has_kev INTEGER NOT NULL DEFAULT 0,
    cves_json TEXT NOT NULL DEFAULT '[]',
    matched_reasons_json TEXT NOT NULL DEFAULT '[]',
    acknowledged INTEGER NOT NULL DEFAULT 0,
    notified INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    UNIQUE(rule_id, cluster_key),
    FOREIGN KEY(rule_id) REFERENCES alert_rules(id) ON DELETE CASCADE,
    FOREIGN KEY(cluster_id) REFERENCES clusters(id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS iocs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ioc_type TEXT NOT NULL,
    value TEXT NOT NULL,
    confidence INTEGER NOT NULL DEFAULT 75,
    malware_family TEXT,
    threat_actor TEXT,
    attack_vector TEXT,
    mitre_techniques_json TEXT NOT NULL DEFAULT '[]',
    source_name TEXT NOT NULL DEFAULT 'Manual / Analyst',
    reference_url TEXT,
    cluster_id INTEGER,
    tags_json TEXT NOT NULL DEFAULT '[]',
    enrichment_json TEXT NOT NULL DEFAULT '{}',
    first_seen_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    ttl_days INTEGER NOT NULL DEFAULT 14,
    status TEXT NOT NULL DEFAULT 'active',
    UNIQUE(ioc_type, value),
    FOREIGN KEY(cluster_id) REFERENCES clusters(id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS ransomware_victims (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    victim_name TEXT NOT NULL,
    group_name TEXT NOT NULL,
    sector TEXT NOT NULL DEFAULT 'Unknown',
    country TEXT,
    website TEXT,
    post_title TEXT,
    discovered_at TEXT NOT NULL,
    published_at TEXT,
    source_url TEXT,
    description TEXT NOT NULL DEFAULT '',
    tags_json TEXT NOT NULL DEFAULT '[]',
    UNIQUE(group_name, victim_name)
);

CREATE TABLE IF NOT EXISTS exposure_mentions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    mention_type TEXT NOT NULL DEFAULT 'infostealer_log',
    matched_domain TEXT NOT NULL,
    source_name TEXT NOT NULL DEFAULT 'Threat Intel Intake',
    actor_or_stealer TEXT,
    access_type TEXT,
    severity TEXT NOT NULL DEFAULT 'high',
    confidence INTEGER NOT NULL DEFAULT 80,
    summary TEXT NOT NULL DEFAULT '',
    reference_url TEXT,
    observed_at TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',
    tags_json TEXT NOT NULL DEFAULT '[]'
);

CREATE TABLE IF NOT EXISTS threat_actors (
    name TEXT PRIMARY KEY,
    aliases_json TEXT NOT NULL DEFAULT '[]',
    country TEXT,
    motivation TEXT,
    first_seen TEXT,
    target_sectors_json TEXT NOT NULL DEFAULT '[]',
    target_countries_json TEXT NOT NULL DEFAULT '[]',
    tools_json TEXT NOT NULL DEFAULT '[]',
    mitre_techniques_json TEXT NOT NULL DEFAULT '[]',
    description TEXT NOT NULL DEFAULT '',
    etda_url TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL DEFAULT 'ETDA Threat Group Cards',
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS malware_families (
    name TEXT PRIMARY KEY,
    common_name TEXT NOT NULL,
    aliases_json TEXT NOT NULL DEFAULT '[]',
    platform TEXT NOT NULL DEFAULT 'multi',
    actors_json TEXT NOT NULL DEFAULT '[]',
    description TEXT NOT NULL DEFAULT '',
    references_json TEXT NOT NULL DEFAULT '[]',
    malpedia_url TEXT NOT NULL DEFAULT '',
    yara_url TEXT,
    source TEXT NOT NULL DEFAULT 'Malpedia (MISP Galaxy)',
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS client_profiles (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    description TEXT NOT NULL DEFAULT '',
    sectors_json TEXT NOT NULL DEFAULT '[]',
    countries_json TEXT NOT NULL DEFAULT '[]',
    vendors_json TEXT NOT NULL DEFAULT '[]',
    products_json TEXT NOT NULL DEFAULT '[]',
    domains_json TEXT NOT NULL DEFAULT '[]',
    keywords_json TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS metadata (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_articles_published ON articles(published_at DESC);
CREATE INDEX IF NOT EXISTS idx_articles_cluster ON articles(cluster_id);
CREATE INDEX IF NOT EXISTS idx_articles_source ON articles(source_id);
CREATE INDEX IF NOT EXISTS idx_clusters_priority ON clusters(priority_score DESC, last_seen DESC);
CREATE INDEX IF NOT EXISTS idx_alert_events_created ON alert_events(acknowledged ASC, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON user_sessions(user_id, revoked, expires_at);
CREATE INDEX IF NOT EXISTS idx_iocs_active ON iocs(status, expires_at DESC, confidence DESC);
CREATE INDEX IF NOT EXISTS idx_iocs_cluster ON iocs(cluster_id);
CREATE INDEX IF NOT EXISTS idx_ransomware_discovered ON ransomware_victims(discovered_at DESC);
CREATE INDEX IF NOT EXISTS idx_exposures_observed ON exposure_mentions(status, observed_at DESC);
CREATE INDEX IF NOT EXISTS idx_malware_common ON malware_families(common_name);
"""

CURATED_FEED_PACK_VERSION = "2026-12-22-awesome-ti-v3"


class Database:
    """SQLite persistence layer for users, sessions, sources, articles, CVE enrichment, clusters, and alerts."""

    def __init__(self, db_path: Path | str | None = None) -> None:
        self.db_path = Path(db_path) if db_path is not None else settings.db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.init_db()

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), timeout=30.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def init_db(self) -> None:
        with self.connect() as conn:
            conn.executescript(SCHEMA_SQL)
            # Safe migration for pre-existing alert_rules tables missing owner_user_id
            cols = {r["name"] for r in conn.execute("PRAGMA table_info(alert_rules)").fetchall()}
            if "owner_user_id" not in cols:
                conn.execute("ALTER TABLE alert_rules ADD COLUMN owner_user_id INTEGER REFERENCES users(id) ON DELETE CASCADE")
            cve_cols = {r["name"] for r in conn.execute("PRAGMA table_info(cves)").fetchall()}
            cve_migrations = [
                ("vuln_name", "TEXT"),
                ("ssvc_exploitation", "TEXT"),
                ("ssvc_automatable", "TEXT"),
                ("ssvc_technical_impact", "TEXT"),
                ("in_vulncheck_kev", "INTEGER NOT NULL DEFAULT 0"),
                ("vulncheck_xdb_count", "INTEGER NOT NULL DEFAULT 0"),
                ("has_nuclei_template", "INTEGER NOT NULL DEFAULT 0"),
                ("nuclei_template_url", "TEXT"),
                ("cpes_json", "TEXT NOT NULL DEFAULT '[]'"),
                ("affected_products_json", "TEXT NOT NULL DEFAULT '[]'"),
            ]
            for col_name, col_def in cve_migrations:
                if col_name not in cve_cols:
                    conn.execute(f"ALTER TABLE cves ADD COLUMN {col_name} {col_def}")
            ioc_cols = {r["name"] for r in conn.execute("PRAGMA table_info(iocs)").fetchall()}
            if "enrichment_json" not in ioc_cols:
                conn.execute("ALTER TABLE iocs ADD COLUMN enrichment_json TEXT NOT NULL DEFAULT '{}'")
            if "corroborating_sources_json" not in ioc_cols:
                conn.execute("ALTER TABLE iocs ADD COLUMN corroborating_sources_json TEXT NOT NULL DEFAULT '[]'")

            src_cols = {r["name"] for r in conn.execute("PRAGMA table_info(sources)").fetchall()}
            src_migrations = [
                ("auth_header_name", "TEXT"),
                ("auth_secret_enc", "TEXT"),
                ("taxii_collection_id", "TEXT"),
                ("fetch_successes", "INTEGER NOT NULL DEFAULT 0"),
                ("fetch_failures", "INTEGER NOT NULL DEFAULT 0"),
                ("consecutive_failures", "INTEGER NOT NULL DEFAULT 0"),
                ("last_new_item_at", "TEXT"),
                ("raw_items_seen", "INTEGER NOT NULL DEFAULT 0"),
                ("strict_gate_dropped", "INTEGER NOT NULL DEFAULT 0"),
            ]
            for col_name, col_def in src_migrations:
                if col_name not in src_cols:
                    conn.execute(f"ALTER TABLE sources ADD COLUMN {col_name} {col_def}")

            art_cols = {r["name"] for r in conn.execute("PRAGMA table_info(articles)").fetchall()}
            if "malware_families_json" not in art_cols:
                conn.execute("ALTER TABLE articles ADD COLUMN malware_families_json TEXT NOT NULL DEFAULT '[]'")

            clu_cols = {r["name"] for r in conn.execute("PRAGMA table_info(clusters)").fetchall()}
            if "malware_families_json" not in clu_cols:
                conn.execute("ALTER TABLE clusters ADD COLUMN malware_families_json TEXT NOT NULL DEFAULT '[]'")

            count = conn.execute("SELECT COUNT(*) FROM sources").fetchone()[0]
            seeded = conn.execute(
                "SELECT value FROM metadata WHERE key = 'defaults_seeded'"
            ).fetchone()
            if count == 0 and not seeded:
                now = utc_now_iso()
                for feed in DEFAULT_FEEDS:
                    enabled_val = 1 if self._default_feed_enabled(feed) else 0
                    conn.execute(
                        """
                        INSERT OR IGNORE INTO sources
                        (name, url, category, feed_type, enabled, trust_weight, poll_interval_minutes, tags_json, created_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            feed["name"],
                            feed["url"],
                            feed["category"],
                            feed["feed_type"],
                            enabled_val,
                            feed["trust_weight"],
                            feed["poll_interval_minutes"],
                            json.dumps(feed.get("tags", [])),
                            now,
                        ),
                    )
                conn.execute(
                    "INSERT OR REPLACE INTO metadata (key, value) VALUES ('defaults_seeded', ?)",
                    (now,),
                )
                conn.execute(
                    "INSERT OR REPLACE INTO metadata (key, value) VALUES ('feed_pack_version', ?)",
                    (CURATED_FEED_PACK_VERSION,),
                )
            else:
                self._migrate_retired_abusech_sources(conn)
                pack_row = conn.execute(
                    "SELECT value FROM metadata WHERE key = 'feed_pack_version'"
                ).fetchone()
                if not pack_row or pack_row["value"] != CURATED_FEED_PACK_VERSION:
                    now = utc_now_iso()
                    for feed in DEFAULT_FEEDS:
                        enabled_val = 1 if self._default_feed_enabled(feed) else 0
                        conn.execute(
                            """
                            INSERT OR IGNORE INTO sources
                            (name, url, category, feed_type, enabled, trust_weight, poll_interval_minutes, tags_json, created_at)
                            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            (
                                feed["name"],
                                feed["url"],
                                feed["category"],
                                feed["feed_type"],
                                enabled_val,
                                feed["trust_weight"],
                                feed["poll_interval_minutes"],
                                json.dumps(feed.get("tags", [])),
                                now,
                            ),
                        )
                    conn.execute(
                        "INSERT OR REPLACE INTO metadata (key, value) VALUES ('feed_pack_version', ?)",
                        (CURATED_FEED_PACK_VERSION,),
                    )

            actor_count = conn.execute("SELECT COUNT(*) FROM threat_actors").fetchone()[0]
            if actor_count == 0:
                from .threat_actors import CURATED_ETDA_ACTORS

                now = utc_now_iso()
                for prof in CURATED_ETDA_ACTORS:
                    conn.execute(
                        """
                        INSERT OR IGNORE INTO threat_actors
                        (name, aliases_json, country, motivation, first_seen, target_sectors_json,
                         target_countries_json, tools_json, mitre_techniques_json, description,
                         etda_url, source, updated_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            prof["name"],
                            json.dumps(prof.get("aliases", [])),
                            prof.get("country"),
                            prof.get("motivation"),
                            prof.get("first_seen"),
                            json.dumps(prof.get("target_sectors", [])),
                            json.dumps(prof.get("target_countries", [])),
                            json.dumps(prof.get("tools", [])),
                            json.dumps(prof.get("mitre_techniques", [])),
                            prof.get("description", ""),
                            prof.get("etda_url", ""),
                            prof.get("source", "ETDA Threat Group Cards"),
                            now,
                        ),
                    )

            mal_count = conn.execute("SELECT COUNT(*) FROM malware_families").fetchone()[0]
            if mal_count == 0:
                from .malware_families import CURATED_MALPEDIA_FAMILIES, malpedia_detail_url

                now = utc_now_iso()
                for mf in CURATED_MALPEDIA_FAMILIES:
                    conn.execute(
                        """
                        INSERT OR IGNORE INTO malware_families
                        (name, common_name, aliases_json, platform, actors_json, description,
                         references_json, malpedia_url, yara_url, source, updated_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            mf["name"],
                            mf["common_name"],
                            json.dumps(mf.get("aliases", [])),
                            mf.get("platform", "multi"),
                            json.dumps(mf.get("actors", [])),
                            mf.get("description", ""),
                            json.dumps(mf.get("references", [])),
                            mf.get("malpedia_url") or malpedia_detail_url(mf["name"]),
                            mf.get("yara_url"),
                            mf.get("source", "Malpedia (MISP Galaxy)"),
                            now,
                        ),
                    )

    @staticmethod
    def _has_abusech_auth_key() -> bool:
        import os
        return bool(
            os.environ.get("ASTIC_ABUSECH_AUTH_KEY")
            or os.environ.get("ABUSECH_AUTH_KEY")
            or settings.abusech_auth_key
        )

    def _default_feed_enabled(self, feed: dict[str, Any]) -> bool:
        if feed.get("requires_auth_key") == "abusech":
            return self._has_abusech_auth_key()
        return bool(feed.get("enabled", True))

    def _migrate_retired_abusech_sources(self, conn: sqlite3.Connection) -> None:
        """Migrate retired keyless abuse.ch legacy export URLs to authenticated Community API v1 endpoints."""
        has_key = self._has_abusech_auth_key()
        migrations = [
            (
                "https://threatfox.abuse.ch/export/json/recent/",
                "https://threatfox-api.abuse.ch/api/v1/",
                "threatfox_json",
            ),
            (
                "https://urlhaus.abuse.ch/downloads/json_recent/",
                "https://urlhaus-api.abuse.ch/v1/urls/recent/limit/100/",
                "urlhaus_json",
            ),
            (
                "https://bazaar.abuse.ch/export/csv/recent/",
                "https://mb-api.abuse.ch/api/v1/",
                "malwarebazaar_json",
            ),
        ]
        for old_url, new_url, new_type in migrations:
            existing_old = conn.execute("SELECT id FROM sources WHERE url = ?", (old_url,)).fetchone()
            if not existing_old:
                continue
            existing_new = conn.execute("SELECT id FROM sources WHERE url = ?", (new_url,)).fetchone()
            if existing_new:
                conn.execute("DELETE FROM sources WHERE id = ?", (existing_old["id"],))
            else:
                conn.execute(
                    """
                    UPDATE sources
                    SET url = ?, feed_type = ?, enabled = ?, last_status = NULL, last_error = NULL
                    WHERE id = ?
                    """,
                    (new_url, new_type, 1 if has_key else 0, existing_old["id"]),
                )
        if has_key:
            for _, new_url, _ in migrations:
                conn.execute(
                    "UPDATE sources SET enabled = 1 WHERE url = ? AND enabled = 0 AND last_error IS NULL",
                    (new_url,),
                )

    # ---- Metadata ----

    def set_meta(self, key: str, value: str) -> None:
        with self.connect() as conn:
            conn.execute("INSERT OR REPLACE INTO metadata (key, value) VALUES (?, ?)", (key, value))

    def get_meta(self, key: str) -> str | None:
        with self.connect() as conn:
            row = conn.execute("SELECT value FROM metadata WHERE key = ?", (key,)).fetchone()
            return row["value"] if row else None

    def delete_meta(self, key: str) -> None:
        with self.connect() as conn:
            conn.execute("DELETE FROM metadata WHERE key = ?", (key,))

    def enable_sources_by_feed_types(self, feed_types: list[str]) -> int:
        if not feed_types:
            return 0
        placeholders = ",".join("?" for _ in feed_types)
        with self.connect() as conn:
            cur = conn.execute(
                f"UPDATE sources SET enabled = 1 WHERE feed_type IN ({placeholders}) AND enabled = 0",
                tuple(feed_types),
            )
            return int(cur.rowcount or 0)

    # ---- Source CRUD ----

    def _row_to_source(self, row: sqlite3.Row) -> SourceOut:
        return SourceOut(
            id=row["id"],
            name=row["name"],
            url=row["url"],
            category=row["category"],
            feed_type=row["feed_type"],
            enabled=bool(row["enabled"]),
            trust_weight=float(row["trust_weight"]),
            poll_interval_minutes=int(row["poll_interval_minutes"]),
            tags=json.loads(row["tags_json"] or "[]"),
            last_fetched_at=row["last_fetched_at"],
            last_status=row["last_status"],
            last_error=row["last_error"],
            article_count=int(row["article_count"]) if "article_count" in row.keys() else 0,
            taxii_collection_id=row["taxii_collection_id"] if "taxii_collection_id" in row.keys() else None,
            auth_header_name=row["auth_header_name"] if "auth_header_name" in row.keys() else None,
            has_auth=bool(row["auth_secret_enc"]) if "auth_secret_enc" in row.keys() else False,
            created_at=row["created_at"],
        )

    def _attach_source_quality(self, sources: list[SourceOut]) -> list[SourceOut]:
        if not sources:
            return sources
        try:
            from .feed_quality import compute_all_source_qualities

            qmap = compute_all_source_qualities(self)
            for s in sources:
                s.quality = qmap.get(s.id)
        except Exception:
            pass
        return sources

    def list_sources(
        self,
        *,
        enabled_only: bool = False,
        category: str | None = None,
    ) -> list[SourceOut]:
        clauses: list[str] = []
        params: list[Any] = []
        if enabled_only:
            clauses.append("s.enabled = 1")
        if category:
            clauses.append("s.category = ?")
            params.append(category)
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"""
            SELECT s.*, COUNT(a.id) AS article_count
            FROM sources s
            LEFT JOIN articles a ON a.source_id = s.id
            {where_sql}
            GROUP BY s.id
            ORDER BY s.category ASC, s.name ASC
        """
        with self.connect() as conn:
            rows = conn.execute(sql, params).fetchall()
            sources = [self._row_to_source(r) for r in rows]
        return self._attach_source_quality(sources)

    def get_source(self, source_id: int) -> SourceOut | None:
        with self.connect() as conn:
            row = conn.execute(
                """
                SELECT s.*, COUNT(a.id) AS article_count
                FROM sources s
                LEFT JOIN articles a ON a.source_id = s.id
                WHERE s.id = ?
                GROUP BY s.id
                """,
                (source_id,),
            ).fetchone()
            if not row:
                return None
            src = self._row_to_source(row)
        self._attach_source_quality([src])
        return src

    def get_source_by_url(self, url: str) -> SourceOut | None:
        with self.connect() as conn:
            row = conn.execute(
                """
                SELECT s.*, COUNT(a.id) AS article_count
                FROM sources s
                LEFT JOIN articles a ON a.source_id = s.id
                WHERE s.url = ?
                GROUP BY s.id
                """,
                (url,),
            ).fetchone()
            return self._row_to_source(row) if row else None

    def get_source_auth(self, source_id: int) -> tuple[str | None, str | None]:
        """Internal helper returning (auth_header_name, decrypted_auth_secret). Never expose via API."""
        with self.connect() as conn:
            row = conn.execute(
                "SELECT auth_header_name, auth_secret_enc FROM sources WHERE id = ?",
                (source_id,),
            ).fetchone()
            if not row:
                return None, None
            hname = row["auth_header_name"]
            enc = row["auth_secret_enc"]
        if not enc:
            return hname, None
        try:
            from .auth import decrypt_secret

            return hname, decrypt_secret(self, enc)
        except Exception:
            return hname, None

    def create_source(self, payload: SourceCreate) -> SourceOut:
        now = utc_now_iso()
        auth_secret_enc: str | None = None
        if payload.auth_secret and payload.auth_secret.strip():
            from .auth import encrypt_secret

            auth_secret_enc = encrypt_secret(self, payload.auth_secret.strip())
        with self.connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO sources
                (name, url, category, feed_type, enabled, trust_weight, poll_interval_minutes,
                 tags_json, taxii_collection_id, auth_header_name, auth_secret_enc, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    payload.name.strip(),
                    payload.url.strip(),
                    payload.category,
                    payload.feed_type,
                    1 if payload.enabled else 0,
                    payload.trust_weight,
                    payload.poll_interval_minutes,
                    json.dumps(payload.tags),
                    (payload.taxii_collection_id or "").strip() or None,
                    (payload.auth_header_name or "").strip() or None,
                    auth_secret_enc,
                    now,
                ),
            )
            source_id = int(cur.lastrowid)
        created = self.get_source(source_id)
        assert created is not None
        return created

    def update_source(self, source_id: int, payload: SourceUpdate) -> SourceOut | None:
        existing = self.get_source(source_id)
        if not existing:
            return None
        updates = payload.model_dump(exclude_unset=True)
        if not updates:
            return existing

        col_map = {
            "name": "name",
            "url": "url",
            "category": "category",
            "feed_type": "feed_type",
            "enabled": "enabled",
            "trust_weight": "trust_weight",
            "poll_interval_minutes": "poll_interval_minutes",
            "tags": "tags_json",
            "taxii_collection_id": "taxii_collection_id",
            "auth_header_name": "auth_header_name",
        }
        set_clauses: list[str] = []
        params: list[Any] = []
        for field, val in updates.items():
            if field == "auth_secret":
                if val is not None:
                    cleaned = str(val).strip()
                    if cleaned:
                        from .auth import encrypt_secret

                        set_clauses.append("auth_secret_enc = ?")
                        params.append(encrypt_secret(self, cleaned))
                    else:
                        set_clauses.append("auth_secret_enc = NULL")
                continue
            col = col_map[field]
            if field == "enabled":
                val = 1 if val else 0
            elif field == "tags":
                val = json.dumps(val or [])
            elif field in ("taxii_collection_id", "auth_header_name"):
                val = (str(val).strip() or None) if val is not None else None
            elif isinstance(val, str):
                val = val.strip()
            set_clauses.append(f"{col} = ?")
            params.append(val)

        if set_clauses:
            params.append(source_id)
            with self.connect() as conn:
                conn.execute(f"UPDATE sources SET {', '.join(set_clauses)} WHERE id = ?", params)
        return self.get_source(source_id)

    def delete_source(self, source_id: int) -> bool:
        with self.connect() as conn:
            cur = conn.execute("DELETE FROM sources WHERE id = ?", (source_id,))
            return cur.rowcount > 0

    def update_source_fetch_status(
        self,
        source_id: int,
        *,
        status: str,
        error: str | None = None,
        new_items: int = 0,
        raw_seen: int = 0,
        dropped: int = 0,
    ) -> None:
        now = utc_now_iso()
        is_ok = status == "ok"
        with self.connect() as conn:
            conn.execute(
                """
                UPDATE sources
                SET last_fetched_at = ?,
                    last_status = ?,
                    last_error = ?,
                    fetch_successes = fetch_successes + ?,
                    fetch_failures = fetch_failures + ?,
                    consecutive_failures = CASE WHEN ? THEN 0 ELSE consecutive_failures + 1 END,
                    last_new_item_at = CASE WHEN ? > 0 THEN ? ELSE last_new_item_at END,
                    raw_items_seen = raw_items_seen + ?,
                    strict_gate_dropped = strict_gate_dropped + ?
                WHERE id = ?
                """,
                (
                    now,
                    status,
                    error,
                    1 if is_ok else 0,
                    0 if is_ok else 1,
                    1 if is_ok else 0,
                    max(0, int(new_items)),
                    now,
                    max(0, int(raw_seen)),
                    max(0, int(dropped)),
                    source_id,
                ),
            )

    def reset_default_sources(self) -> int:
        now = utc_now_iso()
        added = 0
        with self.connect() as conn:
            self._migrate_retired_abusech_sources(conn)
            for feed in DEFAULT_FEEDS:
                enabled_val = 1 if self._default_feed_enabled(feed) else 0
                cur = conn.execute(
                    """
                    INSERT OR IGNORE INTO sources
                    (name, url, category, feed_type, enabled, trust_weight, poll_interval_minutes, tags_json, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        feed["name"],
                        feed["url"],
                        feed["category"],
                        feed["feed_type"],
                        enabled_val,
                        feed["trust_weight"],
                        feed["poll_interval_minutes"],
                        json.dumps(feed.get("tags", [])),
                        now,
                    ),
                )
                added += cur.rowcount
        return added

    # ---- Articles ----

    def upsert_article(self, article: dict[str, Any]) -> tuple[int, bool]:
        """Insert an article if new (deduping on external_id, canonical URL, or normalized title per source); returns (article_id, is_new)."""
        norm_title = normalize_article_title(article.get("title"))
        canon_url = canonicalize_article_url(article.get("url"))

        with self.connect() as conn:
            existing = conn.execute(
                "SELECT id, summary, published_at FROM articles WHERE source_id = ? AND external_id = ?",
                (article["source_id"], article["external_id"]),
            ).fetchone()

            if not existing and (canon_url or len(norm_title) >= 12):
                src_row = conn.execute("SELECT url FROM sources WHERE id = ?", (article["source_id"],)).fetchone()
                src_canon = canonicalize_article_url(src_row["url"]) if src_row else ""
                candidates = conn.execute(
                    """
                    SELECT id, title, url, summary, published_at
                    FROM articles
                    WHERE source_id = ?
                    ORDER BY id DESC
                    LIMIT 250
                    """,
                    (article["source_id"],),
                ).fetchall()
                for cand in candidates:
                    if len(norm_title) >= 12 and normalize_article_title(cand["title"]) == norm_title:
                        existing = cand
                        break
                    if (
                        canon_url
                        and canon_url != src_canon
                        and canonicalize_article_url(cand["url"]) == canon_url
                    ):
                        existing = cand
                        break

            if existing:
                summary_val = article["summary"] or existing["summary"] or ""
                pub_val = article["published_at"]
                if existing["published_at"] and existing["published_at"] < pub_val:
                    pub_val = existing["published_at"]
                conn.execute(
                    """
                    UPDATE articles
                    SET title = ?, url = ?, summary = ?, published_at = ?,
                        cves_json = ?, mitre_techniques_json = ?, attack_vectors_json = ?,
                        threat_actors_json = ?, malware_families_json = ?, vendors_json = ?, exploit_signals_json = ?
                    WHERE id = ?
                    """,
                    (
                        article["title"],
                        article["url"],
                        summary_val,
                        pub_val,
                        json.dumps(article["cves"]),
                        json.dumps(article["mitre_techniques"]),
                        json.dumps(article["attack_vectors"]),
                        json.dumps(article["threat_actors"]),
                        json.dumps(article.get("malware_families", [])),
                        json.dumps(article["vendors"]),
                        json.dumps(article["exploit_signals"]),
                        existing["id"],
                    ),
                )
                return int(existing["id"]), False

            cur = conn.execute(
                """
                INSERT INTO articles
                (source_id, external_id, title, url, summary, published_at, fetched_at,
                 cves_json, mitre_techniques_json, attack_vectors_json,
                 threat_actors_json, malware_families_json, vendors_json, exploit_signals_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    article["source_id"],
                    article["external_id"],
                    article["title"],
                    article["url"],
                    article["summary"],
                    article["published_at"],
                    article.get("fetched_at") or utc_now_iso(),
                    json.dumps(article["cves"]),
                    json.dumps(article["mitre_techniques"]),
                    json.dumps(article["attack_vectors"]),
                    json.dumps(article["threat_actors"]),
                    json.dumps(article.get("malware_families", [])),
                    json.dumps(article["vendors"]),
                    json.dumps(article["exploit_signals"]),
                ),
            )
            return int(cur.lastrowid), True

    def dedupe_articles(self) -> int:
        """Remove duplicate article rows within the same source caused by rotating RSS GUIDs or tracking URLs."""
        with self.connect() as conn:
            src_urls = {
                int(r["id"]): canonicalize_article_url(r["url"])
                for r in conn.execute("SELECT id, url FROM sources").fetchall()
            }
            rows = conn.execute(
                """
                SELECT id, source_id, title, url, summary, published_at, fetched_at
                FROM articles
                ORDER BY source_id ASC, LENGTH(summary) DESC, fetched_at DESC, id DESC
                """
            ).fetchall()

            seen_title: set[tuple[int, str]] = set()
            seen_url: set[tuple[int, str]] = set()
            delete_ids: list[int] = []

            for r in rows:
                sid = int(r["source_id"])
                ntitle = normalize_article_title(r["title"])
                curl = canonicalize_article_url(r["url"])
                src_canon = src_urls.get(sid, "")

                is_dup = False
                if len(ntitle) >= 12 and (sid, ntitle) in seen_title:
                    is_dup = True
                if curl and curl != src_canon and (sid, curl) in seen_url:
                    is_dup = True

                if is_dup:
                    delete_ids.append(int(r["id"]))
                else:
                    if len(ntitle) >= 12:
                        seen_title.add((sid, ntitle))
                    if curl and curl != src_canon:
                        seen_url.add((sid, curl))

            if delete_ids:
                for i in range(0, len(delete_ids), 200):
                    chunk = delete_ids[i : i + 200]
                    placeholders = ",".join("?" for _ in chunk)
                    conn.execute(f"DELETE FROM articles WHERE id IN ({placeholders})", chunk)
            return len(delete_ids)

    def _row_to_article(self, row: sqlite3.Row) -> ArticleOut:
        return ArticleOut(
            id=row["id"],
            source_id=row["source_id"],
            source_name=row["source_name"],
            source_category=row["source_category"],
            title=row["title"],
            url=row["url"],
            summary=row["summary"],
            published_at=row["published_at"],
            fetched_at=row["fetched_at"],
            cves=json.loads(row["cves_json"] or "[]"),
            mitre_techniques=json.loads(row["mitre_techniques_json"] or "[]"),
            attack_vectors=json.loads(row["attack_vectors_json"] or "[]"),
            threat_actors=json.loads(row["threat_actors_json"] or "[]"),
            malware_families=json.loads(row["malware_families_json"] or "[]")
            if "malware_families_json" in row.keys()
            else [],
            vendors=json.loads(row["vendors_json"] or "[]"),
            exploit_signals=json.loads(row["exploit_signals_json"] or "[]"),
            cluster_id=row["cluster_id"],
        )

    def list_articles(
        self,
        *,
        limit: int = 500,
        since_iso: str | None = None,
        source_id: int | None = None,
        cluster_id: int | None = None,
    ) -> list[ArticleOut]:
        clauses: list[str] = []
        params: list[Any] = []
        if since_iso:
            clauses.append("a.published_at >= ?")
            params.append(since_iso)
        if source_id is not None:
            clauses.append("a.source_id = ?")
            params.append(source_id)
        if cluster_id is not None:
            clauses.append("a.cluster_id = ?")
            params.append(cluster_id)
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(limit)
        sql = f"""
            SELECT a.*, s.name AS source_name, s.category AS source_category
            FROM articles a
            JOIN sources s ON s.id = a.source_id
            {where_sql}
            ORDER BY a.published_at DESC, a.id DESC
            LIMIT ?
        """
        with self.connect() as conn:
            rows = conn.execute(sql, params).fetchall()
            return [self._row_to_article(r) for r in rows]

    # ---- CVE Enrichment ----

    def upsert_cve(self, cve: CveEnrichment) -> None:
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO cves
                (cve_id, cvss_score, cvss_version, cvss_severity, cvss_vector,
                 epss_score, epss_percentile, in_kev, kev_date_added, kev_due_date,
                 kev_ransomware_use, exploit_maturity, cwe_ids_json, attack_vector,
                 vuln_name, description, poc_references_json,
                 ssvc_exploitation, ssvc_automatable, ssvc_technical_impact,
                 in_vulncheck_kev, vulncheck_xdb_count, has_nuclei_template,
                 nuclei_template_url, cpes_json, affected_products_json, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(cve_id) DO UPDATE SET
                    cvss_score = COALESCE(excluded.cvss_score, cves.cvss_score),
                    cvss_version = COALESCE(excluded.cvss_version, cves.cvss_version),
                    cvss_severity = COALESCE(excluded.cvss_severity, cves.cvss_severity),
                    cvss_vector = COALESCE(excluded.cvss_vector, cves.cvss_vector),
                    epss_score = COALESCE(excluded.epss_score, cves.epss_score),
                    epss_percentile = COALESCE(excluded.epss_percentile, cves.epss_percentile),
                    in_kev = MAX(excluded.in_kev, cves.in_kev),
                    kev_date_added = COALESCE(excluded.kev_date_added, cves.kev_date_added),
                    kev_due_date = COALESCE(excluded.kev_due_date, cves.kev_due_date),
                    kev_ransomware_use = COALESCE(excluded.kev_ransomware_use, cves.kev_ransomware_use),
                    exploit_maturity = excluded.exploit_maturity,
                    cwe_ids_json = CASE WHEN excluded.cwe_ids_json != '[]' THEN excluded.cwe_ids_json ELSE cves.cwe_ids_json END,
                    attack_vector = COALESCE(excluded.attack_vector, cves.attack_vector),
                    vuln_name = COALESCE(excluded.vuln_name, cves.vuln_name),
                    description = COALESCE(excluded.description, cves.description),
                    poc_references_json = CASE WHEN excluded.poc_references_json != '[]' THEN excluded.poc_references_json ELSE cves.poc_references_json END,
                    ssvc_exploitation = COALESCE(excluded.ssvc_exploitation, cves.ssvc_exploitation),
                    ssvc_automatable = COALESCE(excluded.ssvc_automatable, cves.ssvc_automatable),
                    ssvc_technical_impact = COALESCE(excluded.ssvc_technical_impact, cves.ssvc_technical_impact),
                    in_vulncheck_kev = MAX(excluded.in_vulncheck_kev, cves.in_vulncheck_kev),
                    vulncheck_xdb_count = MAX(excluded.vulncheck_xdb_count, cves.vulncheck_xdb_count),
                    has_nuclei_template = MAX(excluded.has_nuclei_template, cves.has_nuclei_template),
                    nuclei_template_url = COALESCE(excluded.nuclei_template_url, cves.nuclei_template_url),
                    cpes_json = CASE WHEN excluded.cpes_json != '[]' THEN excluded.cpes_json ELSE cves.cpes_json END,
                    affected_products_json = CASE WHEN excluded.affected_products_json != '[]' THEN excluded.affected_products_json ELSE cves.affected_products_json END,
                    updated_at = excluded.updated_at
                """,
                (
                    cve.cve_id.upper(),
                    cve.cvss_score,
                    cve.cvss_version,
                    cve.cvss_severity,
                    cve.cvss_vector,
                    cve.epss_score,
                    cve.epss_percentile,
                    1 if cve.in_kev else 0,
                    cve.kev_date_added,
                    cve.kev_due_date,
                    cve.kev_ransomware_use,
                    cve.exploit_maturity,
                    json.dumps(cve.cwe_ids),
                    cve.attack_vector,
                    cve.vuln_name,
                    cve.description,
                    json.dumps(cve.poc_references),
                    cve.ssvc_exploitation,
                    cve.ssvc_automatable,
                    cve.ssvc_technical_impact,
                    1 if cve.in_vulncheck_kev else 0,
                    int(cve.vulncheck_xdb_count or 0),
                    1 if cve.has_nuclei_template else 0,
                    cve.nuclei_template_url,
                    json.dumps(cve.cpes),
                    json.dumps(cve.affected_products),
                    cve.updated_at or utc_now_iso(),
                ),
            )

    def _row_to_cve(self, row: sqlite3.Row) -> CveEnrichment:
        keys = set(row.keys())
        return CveEnrichment(
            cve_id=row["cve_id"],
            cvss_score=row["cvss_score"],
            cvss_version=row["cvss_version"],
            cvss_severity=row["cvss_severity"],
            cvss_vector=row["cvss_vector"],
            epss_score=row["epss_score"],
            epss_percentile=row["epss_percentile"],
            in_kev=bool(row["in_kev"]),
            kev_date_added=row["kev_date_added"],
            kev_due_date=row["kev_due_date"],
            kev_ransomware_use=row["kev_ransomware_use"],
            exploit_maturity=row["exploit_maturity"],
            cwe_ids=json.loads(row["cwe_ids_json"] or "[]"),
            attack_vector=row["attack_vector"],
            vuln_name=row["vuln_name"] if "vuln_name" in keys else None,
            description=row["description"],
            poc_references=json.loads(row["poc_references_json"] or "[]"),
            ssvc_exploitation=row["ssvc_exploitation"] if "ssvc_exploitation" in keys else None,
            ssvc_automatable=row["ssvc_automatable"] if "ssvc_automatable" in keys else None,
            ssvc_technical_impact=row["ssvc_technical_impact"] if "ssvc_technical_impact" in keys else None,
            in_vulncheck_kev=bool(row["in_vulncheck_kev"]) if "in_vulncheck_kev" in keys else False,
            vulncheck_xdb_count=int(row["vulncheck_xdb_count"] or 0) if "vulncheck_xdb_count" in keys else 0,
            has_nuclei_template=bool(row["has_nuclei_template"]) if "has_nuclei_template" in keys else False,
            nuclei_template_url=row["nuclei_template_url"] if "nuclei_template_url" in keys else None,
            cpes=json.loads(row["cpes_json"] or "[]") if "cpes_json" in keys else [],
            affected_products=json.loads(row["affected_products_json"] or "[]") if "affected_products_json" in keys else [],
            updated_at=row["updated_at"],
        )

    def get_cves_map(self, cve_ids: list[str] | None = None) -> dict[str, CveEnrichment]:
        with self.connect() as conn:
            if cve_ids is None:
                rows = conn.execute("SELECT * FROM cves ORDER BY cvss_score DESC NULLS LAST").fetchall()
            elif not cve_ids:
                return {}
            else:
                placeholders = ",".join("?" for _ in cve_ids)
                rows = conn.execute(
                    f"SELECT * FROM cves WHERE cve_id IN ({placeholders})",
                    [c.upper() for c in cve_ids],
                ).fetchall()
            return {r["cve_id"]: self._row_to_cve(r) for r in rows}

    def list_cves(self, *, kev_only: bool = False, sort: str = "priority", limit: int = 100) -> list[CveEnrichment]:
        where = "WHERE in_kev = 1" if kev_only else ""
        if sort == "recent":
            order_by = "kev_date_added DESC NULLS LAST, cvss_score DESC NULLS LAST, epss_score DESC NULLS LAST"
        elif sort == "cvss":
            order_by = "cvss_score DESC NULLS LAST, epss_score DESC NULLS LAST, kev_date_added DESC NULLS LAST"
        else:
            order_by = "in_kev DESC, epss_score DESC NULLS LAST, cvss_score DESC NULLS LAST"
        with self.connect() as conn:
            rows = conn.execute(
                f"""
                SELECT * FROM cves
                {where}
                ORDER BY {order_by}
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
            return [self._row_to_cve(r) for r in rows]

    def list_cisa_kev_bulletins(self, *, limit: int = 25) -> list[ArticleOut]:
        """Return recent CISA 'Adds ... Known Exploited Vulnerabilities to Catalog' summary bulletins."""
        with self.connect() as conn:
            rows = conn.execute(
                """
                SELECT a.*, s.name AS source_name, s.category AS source_category
                FROM articles a
                JOIN sources s ON s.id = a.source_id
                WHERE LOWER(a.title) LIKE 'cisa adds %'
                  AND LOWER(a.title) LIKE '%known exploited%'
                ORDER BY a.published_at DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
            return [self._row_to_article(r) for r in rows]

    def get_kev_catalog(self, *, sort: str = "recent", limit: int = 200) -> dict[str, Any]:
        """Return CISA KEV catalog additions (linked to active clusters) and CISA KEV release bulletins."""
        from .extraction import CVE_PATTERN, sort_cves_newest_first

        kev_cves = self.list_cves(kev_only=True, sort=sort, limit=limit)
        bulletins_raw = self.list_cisa_kev_bulletins(limit=20)

        # Map each CVE ID -> best matching active cluster (preferring focused single-CVE cluster)
        cluster_by_cve: dict[str, tuple[int, str, int]] = {}
        with self.connect() as conn:
            c_rows = conn.execute(
                "SELECT id, title, cves_json FROM clusters ORDER BY priority_score DESC"
            ).fetchall()
            for r in c_rows:
                c_list = json.loads(r["cves_json"] or "[]")
                for cid in c_list:
                    key = str(cid).upper()
                    existing = cluster_by_cve.get(key)
                    if existing is None or (len(c_list) == 1 and existing[2] > 1):
                        cluster_by_cve[key] = (int(r["id"]), str(r["title"]), len(c_list))

        cve_items: list[dict[str, Any]] = []
        for enr in kev_cves:
            item = enr.model_dump()
            linked = cluster_by_cve.get(enr.cve_id.upper())
            item["cluster_id"] = linked[0] if linked else None
            item["cluster_title"] = linked[1] if linked else None
            cve_items.append(item)

        bulletin_items: list[dict[str, Any]] = []
        for art in bulletins_raw:
            raw_cves = {c.upper() for c in art.cves}
            raw_cves.update(m.upper() for m in CVE_PATTERN.findall(f"{art.title} {art.summary} {art.url}"))
            bulletin_items.append(
                {
                    "id": art.id,
                    "title": art.title,
                    "url": art.url,
                    "summary": art.summary,
                    "published_at": art.published_at,
                    "source_name": art.source_name,
                    "cves": sort_cves_newest_first(raw_cves),
                }
            )

        return {
            "total_kev": len(cve_items),
            "cves": cve_items,
            "bulletins": bulletin_items,
        }

    # ---- Clusters ----

    def replace_clusters(self, cluster_records: list[dict[str, Any]]) -> int:
        """Rebuild cluster assignments atomically (including many-to-many cluster_articles links)."""
        with self.connect() as conn:
            conn.execute("DELETE FROM cluster_articles")
            conn.execute("UPDATE articles SET cluster_id = NULL")
            conn.execute("DELETE FROM clusters")
            for rec in cluster_records:
                cur = conn.execute(
                    """
                    INSERT INTO clusters
                    (cluster_key, title, summary, primary_attack_vector, attack_vectors_json,
                     categories_json, cves_json, mitre_techniques_json, threat_actors_json,
                     malware_families_json, vendors_json, max_cvss, max_epss, has_kev, exploit_maturity,
                     priority_score, severity_tier, article_count, source_count,
                     clustering_method, first_seen, last_seen)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        rec["cluster_key"],
                        rec["title"],
                        rec["summary"],
                        rec["primary_attack_vector"],
                        json.dumps(rec["attack_vectors"]),
                        json.dumps(rec["categories"]),
                        json.dumps(rec["cves"]),
                        json.dumps(rec["mitre_techniques"]),
                        json.dumps(rec["threat_actors"]),
                        json.dumps(rec.get("malware_families", [])),
                        json.dumps(rec["vendors"]),
                        rec["max_cvss"],
                        rec["max_epss"],
                        1 if rec["has_kev"] else 0,
                        rec["exploit_maturity"],
                        rec["priority_score"],
                        rec["severity_tier"],
                        rec["article_count"],
                        rec["source_count"],
                        rec["clustering_method"],
                        rec["first_seen"],
                        rec["last_seen"],
                    ),
                )
                cluster_id = int(cur.lastrowid)
                article_ids = list(dict.fromkeys(rec["article_ids"]))
                if article_ids:
                    conn.executemany(
                        "INSERT OR IGNORE INTO cluster_articles (cluster_id, article_id) VALUES (?, ?)",
                        [(cluster_id, aid) for aid in article_ids],
                    )
                    placeholders = ",".join("?" for _ in article_ids)
                    conn.execute(
                        f"UPDATE articles SET cluster_id = COALESCE(cluster_id, ?) WHERE id IN ({placeholders})",
                        [cluster_id, *article_ids],
                    )
        return len(cluster_records)

    def _hydrate_clusters(self, rows: list[sqlite3.Row], include_articles: bool = True) -> list[ClusterOut]:
        if not rows:
            return []
        cluster_ids = [r["id"] for r in rows]
        all_cves: set[str] = set()
        for r in rows:
            for c in json.loads(r["cves_json"] or "[]"):
                all_cves.add(c)
        cves_map = self.get_cves_map(list(all_cves)) if all_cves else {}

        articles_by_cluster: dict[int, list[ArticleOut]] = {cid: [] for cid in cluster_ids}
        if include_articles:
            placeholders = ",".join("?" for _ in cluster_ids)
            with self.connect() as conn:
                ca_rows = conn.execute(
                    f"""
                    SELECT ca.cluster_id AS link_cluster_id, a.*, s.name AS source_name, s.category AS source_category
                    FROM cluster_articles ca
                    JOIN articles a ON a.id = ca.article_id
                    JOIN sources s ON s.id = a.source_id
                    WHERE ca.cluster_id IN ({placeholders})
                    ORDER BY a.published_at DESC
                    """,
                    cluster_ids,
                ).fetchall()
                if ca_rows:
                    for ar in ca_rows:
                        art = self._row_to_article(ar)
                        link_cid = int(ar["link_cluster_id"])
                        art.cluster_id = link_cid
                        articles_by_cluster[link_cid].append(art)
                else:
                    # Legacy fallback before cluster_articles is populated
                    a_rows = conn.execute(
                        f"""
                        SELECT a.*, s.name AS source_name, s.category AS source_category
                        FROM articles a
                        JOIN sources s ON s.id = a.source_id
                        WHERE a.cluster_id IN ({placeholders})
                        ORDER BY a.published_at DESC
                        """,
                        cluster_ids,
                    ).fetchall()
                    for ar in a_rows:
                        art = self._row_to_article(ar)
                        if art.cluster_id is not None:
                            articles_by_cluster[art.cluster_id].append(art)

        from .malware_families import malpedia_detail_url
        from .mitre_attack import MITRE_ID_RE, build_mitre_details
        from .threat_actors import etda_card_url

        all_actor_names: set[str] = set()
        all_malware_names: set[str] = set()
        for r in rows:
            for ac in json.loads(r["threat_actors_json"] or "[]"):
                if ac:
                    all_actor_names.add(str(ac))
            if "malware_families_json" in r.keys():
                for mf in json.loads(r["malware_families_json"] or "[]"):
                    if mf:
                        all_malware_names.add(str(mf))
        actor_map = self.get_threat_actors_map(list(all_actor_names)) if all_actor_names else {}
        malware_map = self.get_malware_families_map(list(all_malware_names)) if all_malware_names else {}

        result: list[ClusterOut] = []
        for r in rows:
            cve_list = json.loads(r["cves_json"] or "[]")
            cve_details = [cves_map[c] for c in cve_list if c in cves_map]
            mitre_list = json.loads(r["mitre_techniques_json"] or "[]")
            actor_list = json.loads(r["threat_actors_json"] or "[]")
            malware_list = (
                json.loads(r["malware_families_json"] or "[]")
                if "malware_families_json" in r.keys()
                else []
            )
            cluster_articles = articles_by_cluster.get(r["id"], [])

            explicit_mitre: set[str] = set()
            for art in cluster_articles:
                explicit_mitre.update(m.upper() for m in MITRE_ID_RE.findall(f"{art.title} {art.summary}"))

            actor_profiles: list[ThreatActorProfileOut] = []
            actor_mitre_set: set[str] = set()
            for ac_name in actor_list:
                prof = actor_map.get(ac_name.lower())
                if prof is None:
                    prof = ThreatActorProfileOut(
                        name=ac_name,
                        etda_url=etda_card_url(ac_name),
                        source="ETDA Threat Group Cards",
                    )
                actor_profiles.append(prof)
                actor_mitre_set.update(t.upper() for t in prof.mitre_techniques)

            malware_profiles: list[MalwareFamilyProfileOut] = []
            for mf_name in malware_list:
                mp = malware_map.get(mf_name.lower())
                if mp is None:
                    mp = MalwareFamilyProfileOut(
                        name=mf_name.lower().replace(" ", "_"),
                        common_name=mf_name,
                        malpedia_url=malpedia_detail_url(mf_name),
                        source="Malpedia (MISP Galaxy)",
                    )
                malware_profiles.append(mp)

            mitre_details = [
                MitreTechniqueOut(**d)
                for d in build_mitre_details(
                    mitre_list,
                    explicit_ids=explicit_mitre,
                    actor_ids=actor_mitre_set - explicit_mitre,
                )
            ]

            result.append(
                ClusterOut(
                    id=r["id"],
                    cluster_key=r["cluster_key"],
                    title=r["title"],
                    summary=r["summary"],
                    primary_attack_vector=r["primary_attack_vector"],
                    attack_vectors=json.loads(r["attack_vectors_json"] or "[]"),
                    categories=json.loads(r["categories_json"] or "[]"),
                    cves=cve_list,
                    cve_details=cve_details,
                    mitre_techniques=mitre_list,
                    mitre_details=mitre_details,
                    threat_actors=actor_list,
                    actor_profiles=actor_profiles,
                    malware_families=malware_list,
                    malware_profiles=malware_profiles,
                    vendors=json.loads(r["vendors_json"] or "[]"),
                    max_cvss=r["max_cvss"],
                    max_epss=r["max_epss"],
                    has_kev=bool(r["has_kev"]),
                    exploit_maturity=r["exploit_maturity"],
                    priority_score=float(r["priority_score"]),
                    severity_tier=r["severity_tier"],
                    article_count=int(r["article_count"]),
                    source_count=int(r["source_count"]),
                    clustering_method=r["clustering_method"],
                    first_seen=r["first_seen"],
                    last_seen=r["last_seen"],
                    articles=cluster_articles,
                )
            )
        return result

    # ---- ETDA Threat Group Cards / Threat Actors ----

    def _row_to_threat_actor(self, row: sqlite3.Row) -> ThreatActorProfileOut:
        return ThreatActorProfileOut(
            name=row["name"],
            aliases=json.loads(row["aliases_json"] or "[]"),
            country=row["country"],
            motivation=row["motivation"],
            first_seen=row["first_seen"],
            target_sectors=json.loads(row["target_sectors_json"] or "[]"),
            target_countries=json.loads(row["target_countries_json"] or "[]"),
            tools=json.loads(row["tools_json"] or "[]"),
            mitre_techniques=json.loads(row["mitre_techniques_json"] or "[]"),
            description=row["description"] or "",
            etda_url=row["etda_url"] or "",
            source=row["source"] or "ETDA Threat Group Cards",
        )

    def upsert_threat_actors(
        self,
        actors: list[dict[str, Any]],
        *,
        preserve_existing: bool = True,
    ) -> int:
        if not actors:
            return 0
        now = utc_now_iso()
        sql = (
            """
            INSERT INTO threat_actors
            (name, aliases_json, country, motivation, first_seen, target_sectors_json,
             target_countries_json, tools_json, mitre_techniques_json, description,
             etda_url, source, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(name) DO UPDATE SET
                aliases_json = CASE WHEN threat_actors.aliases_json = '[]' THEN excluded.aliases_json ELSE threat_actors.aliases_json END,
                country = COALESCE(threat_actors.country, excluded.country),
                motivation = COALESCE(threat_actors.motivation, excluded.motivation),
                first_seen = COALESCE(threat_actors.first_seen, excluded.first_seen),
                target_sectors_json = CASE WHEN threat_actors.target_sectors_json = '[]' THEN excluded.target_sectors_json ELSE threat_actors.target_sectors_json END,
                target_countries_json = CASE WHEN threat_actors.target_countries_json = '[]' THEN excluded.target_countries_json ELSE threat_actors.target_countries_json END,
                tools_json = CASE WHEN threat_actors.tools_json = '[]' THEN excluded.tools_json ELSE threat_actors.tools_json END,
                mitre_techniques_json = CASE WHEN threat_actors.mitre_techniques_json = '[]' THEN excluded.mitre_techniques_json ELSE threat_actors.mitre_techniques_json END,
                description = CASE WHEN threat_actors.description = '' THEN excluded.description ELSE threat_actors.description END,
                etda_url = CASE WHEN threat_actors.etda_url = '' THEN excluded.etda_url ELSE threat_actors.etda_url END,
                updated_at = excluded.updated_at
            """
            if preserve_existing
            else """
            INSERT INTO threat_actors
            (name, aliases_json, country, motivation, first_seen, target_sectors_json,
             target_countries_json, tools_json, mitre_techniques_json, description,
             etda_url, source, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(name) DO UPDATE SET
                aliases_json = excluded.aliases_json,
                country = COALESCE(excluded.country, threat_actors.country),
                motivation = COALESCE(excluded.motivation, threat_actors.motivation),
                first_seen = COALESCE(excluded.first_seen, threat_actors.first_seen),
                target_sectors_json = excluded.target_sectors_json,
                target_countries_json = excluded.target_countries_json,
                tools_json = excluded.tools_json,
                mitre_techniques_json = excluded.mitre_techniques_json,
                description = excluded.description,
                etda_url = excluded.etda_url,
                source = excluded.source,
                updated_at = excluded.updated_at
            """
        )
        with self.connect() as conn:
            conn.executemany(
                sql,
                [
                    (
                        str(p["name"]).strip(),
                        json.dumps(p.get("aliases", [])),
                        p.get("country"),
                        p.get("motivation"),
                        p.get("first_seen"),
                        json.dumps(p.get("target_sectors", [])),
                        json.dumps(p.get("target_countries", [])),
                        json.dumps(p.get("tools", [])),
                        json.dumps(p.get("mitre_techniques", [])),
                        p.get("description", ""),
                        p.get("etda_url", ""),
                        p.get("source", "ETDA Threat Group Cards"),
                        now,
                    )
                    for p in actors
                    if p.get("name")
                ],
            )
        return len(actors)

    def list_threat_actors(
        self,
        *,
        search: str | None = None,
        limit: int = 200,
    ) -> list[ThreatActorProfileOut]:
        with self.connect() as conn:
            if search and search.strip():
                like = f"%{search.strip()}%"
                rows = conn.execute(
                    """
                    SELECT * FROM threat_actors
                    WHERE name LIKE ? OR aliases_json LIKE ? OR country LIKE ?
                       OR target_sectors_json LIKE ? OR tools_json LIKE ? OR description LIKE ?
                    ORDER BY name ASC
                    LIMIT ?
                    """,
                    (like, like, like, like, like, like, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM threat_actors ORDER BY name ASC LIMIT ?",
                    (limit,),
                ).fetchall()
            return [self._row_to_threat_actor(r) for r in rows]

    def get_threat_actors_map(self, names: list[str]) -> dict[str, ThreatActorProfileOut]:
        """Look up ThreatActorProfileOut by canonical name or alias (lowercased key)."""
        if not names:
            return {}
        wanted = {n.strip().lower() for n in names if n and n.strip()}
        result: dict[str, ThreatActorProfileOut] = {}
        with self.connect() as conn:
            rows = conn.execute("SELECT * FROM threat_actors").fetchall()
            for r in rows:
                prof = self._row_to_threat_actor(r)
                keys = {prof.name.lower(), *(a.lower() for a in prof.aliases)}
                for k in keys & wanted:
                    result.setdefault(k, prof)
        return result

    # ---- Malpedia Malware Family Encyclopedia ----

    @staticmethod
    def _row_to_malware_family(row: sqlite3.Row) -> MalwareFamilyProfileOut:
        return MalwareFamilyProfileOut(
            name=row["name"],
            common_name=row["common_name"],
            aliases=json.loads(row["aliases_json"] or "[]"),
            platform=row["platform"] or "multi",
            actors=json.loads(row["actors_json"] or "[]"),
            description=row["description"] or "",
            references=json.loads(row["references_json"] or "[]"),
            malpedia_url=row["malpedia_url"] or "",
            yara_url=row["yara_url"],
            source=row["source"] or "Malpedia (MISP Galaxy)",
        )

    def upsert_malware_families(self, families: list[dict[str, Any]]) -> int:
        if not families:
            return 0
        now = utc_now_iso()
        with self.connect() as conn:
            conn.executemany(
                """
                INSERT INTO malware_families
                (name, common_name, aliases_json, platform, actors_json, description,
                 references_json, malpedia_url, yara_url, source, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(name) DO UPDATE SET
                    common_name = excluded.common_name,
                    aliases_json = CASE WHEN excluded.aliases_json = '[]' THEN malware_families.aliases_json ELSE excluded.aliases_json END,
                    platform = excluded.platform,
                    actors_json = CASE WHEN excluded.actors_json = '[]' THEN malware_families.actors_json ELSE excluded.actors_json END,
                    description = CASE WHEN excluded.description = '' THEN malware_families.description ELSE excluded.description END,
                    references_json = CASE WHEN excluded.references_json = '[]' THEN malware_families.references_json ELSE excluded.references_json END,
                    malpedia_url = CASE WHEN excluded.malpedia_url = '' THEN malware_families.malpedia_url ELSE excluded.malpedia_url END,
                    yara_url = COALESCE(excluded.yara_url, malware_families.yara_url),
                    source = excluded.source,
                    updated_at = excluded.updated_at
                """,
                [
                    (
                        str(f["name"]).strip().lower(),
                        str(f.get("common_name") or f["name"]).strip(),
                        json.dumps(f.get("aliases", [])),
                        str(f.get("platform") or "multi").strip().lower(),
                        json.dumps(f.get("actors", [])),
                        str(f.get("description") or "").strip(),
                        json.dumps(f.get("references", [])),
                        str(f.get("malpedia_url") or "").strip(),
                        f.get("yara_url"),
                        str(f.get("source") or "Malpedia (MISP Galaxy)"),
                        now,
                    )
                    for f in families
                    if f.get("name")
                ],
            )
        return len(families)

    def list_malware_families(
        self,
        *,
        search: str | None = None,
        platform: str | None = None,
        limit: int = 200,
    ) -> list[MalwareFamilyProfileOut]:
        clauses: list[str] = []
        params: list[Any] = []
        if search and search.strip():
            like = f"%{search.strip()}%"
            clauses.append(
                "(name LIKE ? OR common_name LIKE ? OR aliases_json LIKE ? OR actors_json LIKE ? OR description LIKE ?)"
            )
            params.extend([like, like, like, like, like])
        if platform and platform.strip():
            clauses.append("platform = ?")
            params.append(platform.strip().lower())
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(limit)
        with self.connect() as conn:
            rows = conn.execute(
                f"SELECT * FROM malware_families {where_sql} ORDER BY common_name ASC LIMIT ?",
                params,
            ).fetchall()
            return [self._row_to_malware_family(r) for r in rows]

    def get_malware_families_map(self, names: list[str]) -> dict[str, MalwareFamilyProfileOut]:
        if not names:
            return {}
        wanted = {n.strip().lower() for n in names if n and n.strip()}
        result: dict[str, MalwareFamilyProfileOut] = {}
        with self.connect() as conn:
            rows = conn.execute("SELECT * FROM malware_families").fetchall()
            for r in rows:
                prof = self._row_to_malware_family(r)
                keys = {prof.name.lower(), prof.common_name.lower(), *(a.lower() for a in prof.aliases)}
                for k in keys & wanted:
                    result.setdefault(k, prof)
        return result

    def list_clusters(
        self,
        *,
        search: str | None = None,
        category: str | None = None,
        attack_vector: str | None = None,
        exploit_maturity: str | None = None,
        kev_only: bool = False,
        min_cvss: float | None = None,
        min_epss: float | None = None,
        min_priority: float | None = None,
        since_iso: str | None = None,
        until_iso: str | None = None,
        sort: str = "priority",
        limit: int = 100,
    ) -> list[ClusterOut]:
        clauses: list[str] = []
        params: list[Any] = []
        if kev_only:
            clauses.append("has_kev = 1")
        if min_cvss is not None:
            clauses.append("max_cvss >= ?")
            params.append(min_cvss)
        if min_epss is not None:
            clauses.append("max_epss >= ?")
            params.append(min_epss)
        if min_priority is not None:
            clauses.append("priority_score >= ?")
            params.append(min_priority)
        if since_iso:
            clauses.append("last_seen >= ?")
            params.append(since_iso)
        if until_iso:
            clauses.append("last_seen < ?")
            params.append(until_iso)
        if category:
            clauses.append("categories_json LIKE ?")
            params.append(f'%"{category}"%')
        if attack_vector:
            clauses.append("(primary_attack_vector = ? OR attack_vectors_json LIKE ?)")
            params.extend([attack_vector, f'%"{attack_vector}"%'])
        if exploit_maturity:
            clauses.append("exploit_maturity = ?")
            params.append(exploit_maturity)
        if search:
            q = f"%{search.strip()}%"
            clauses.append(
                "(title LIKE ? OR summary LIKE ? OR cves_json LIKE ? OR vendors_json LIKE ? OR threat_actors_json LIKE ? OR attack_vectors_json LIKE ?)"
            )
            params.extend([q, q, q, q, q, q])

        order_map = {
            "priority": "priority_score DESC, last_seen DESC",
            "recent": "last_seen DESC, priority_score DESC",
            "newest": "first_seen DESC, priority_score DESC",
            "cvss": "max_cvss DESC NULLS LAST, priority_score DESC",
            "epss": "max_epss DESC NULLS LAST, priority_score DESC",
            "sources": "source_count DESC, priority_score DESC",
        }
        order_sql = order_map.get(sort, order_map["priority"])
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(limit)
        with self.connect() as conn:
            rows = conn.execute(
                f"SELECT * FROM clusters {where_sql} ORDER BY {order_sql} LIMIT ?",
                params,
            ).fetchall()
        return self._hydrate_clusters(rows, include_articles=True)

    def get_cluster(self, cluster_id: int) -> ClusterOut | None:
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM clusters WHERE id = ?", (cluster_id,)).fetchone()
        if not row:
            return None
        return self._hydrate_clusters([row], include_articles=True)[0]

    # ---- Alert Rules & Events ----

    def _row_to_alert_rule(self, row: sqlite3.Row) -> AlertRuleOut:
        owner_id = row["owner_user_id"] if "owner_user_id" in row.keys() else None
        return AlertRuleOut(
            id=row["id"],
            owner_user_id=owner_id,
            is_shared=owner_id is None,
            name=row["name"],
            description=row["description"] or "",
            enabled=bool(row["enabled"]),
            keywords=json.loads(row["keywords_json"] or "[]"),
            vendors=json.loads(row["vendors_json"] or "[]"),
            attack_vectors=json.loads(row["attack_vectors_json"] or "[]"),
            categories=json.loads(row["categories_json"] or "[]"),
            threat_actors=json.loads(row["threat_actors_json"] or "[]"),
            exploit_maturities=json.loads(row["exploit_maturities_json"] or "[]"),
            min_priority=row["min_priority"],
            min_cvss=row["min_cvss"],
            min_epss=row["min_epss"],
            kev_only=bool(row["kev_only"]),
            webhook_url=row["webhook_url"],
            email_to=json.loads(row["email_to_json"] or "[]"),
            trigger_count=int(row["trigger_count"] or 0),
            last_triggered_at=row["last_triggered_at"],
            created_at=row["created_at"],
        )

    def list_alert_rules(
        self,
        *,
        enabled_only: bool = False,
        user_id: int | None = None,
    ) -> list[AlertRuleOut]:
        clauses: list[str] = []
        params: list[Any] = []
        if enabled_only:
            clauses.append("enabled = 1")
        if user_id is not None:
            clauses.append("(owner_user_id IS NULL OR owner_user_id = ?)")
            params.append(user_id)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self.connect() as conn:
            rows = conn.execute(
                f"SELECT * FROM alert_rules {where} ORDER BY enabled DESC, name ASC",
                params,
            ).fetchall()
            return [self._row_to_alert_rule(r) for r in rows]

    def get_alert_rule(self, rule_id: int) -> AlertRuleOut | None:
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM alert_rules WHERE id = ?", (rule_id,)).fetchone()
            return self._row_to_alert_rule(row) if row else None

    def create_alert_rule(
        self,
        payload: AlertRuleCreate,
        *,
        owner_user_id: int | None = None,
    ) -> AlertRuleOut:
        now = utc_now_iso()
        with self.connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO alert_rules
                (owner_user_id, name, description, enabled, keywords_json, vendors_json, attack_vectors_json,
                 categories_json, threat_actors_json, exploit_maturities_json,
                 min_priority, min_cvss, min_epss, kev_only, webhook_url, email_to_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    owner_user_id,
                    payload.name.strip(),
                    payload.description.strip(),
                    1 if payload.enabled else 0,
                    json.dumps(payload.keywords),
                    json.dumps(payload.vendors),
                    json.dumps(payload.attack_vectors),
                    json.dumps(payload.categories),
                    json.dumps(payload.threat_actors),
                    json.dumps(payload.exploit_maturities),
                    payload.min_priority,
                    payload.min_cvss,
                    payload.min_epss,
                    1 if payload.kev_only else 0,
                    payload.webhook_url.strip() if payload.webhook_url else None,
                    json.dumps(payload.email_to),
                    now,
                ),
            )
            rule_id = int(cur.lastrowid)
        created = self.get_alert_rule(rule_id)
        assert created is not None
        return created

    def update_alert_rule(self, rule_id: int, payload: AlertRuleUpdate) -> AlertRuleOut | None:
        existing = self.get_alert_rule(rule_id)
        if not existing:
            return None
        updates = payload.model_dump(exclude_unset=True)
        if not updates:
            return existing

        col_map = {
            "name": "name",
            "description": "description",
            "enabled": "enabled",
            "keywords": "keywords_json",
            "vendors": "vendors_json",
            "attack_vectors": "attack_vectors_json",
            "categories": "categories_json",
            "threat_actors": "threat_actors_json",
            "exploit_maturities": "exploit_maturities_json",
            "min_priority": "min_priority",
            "min_cvss": "min_cvss",
            "min_epss": "min_epss",
            "kev_only": "kev_only",
            "webhook_url": "webhook_url",
            "email_to": "email_to_json",
        }
        set_clauses: list[str] = []
        params: list[Any] = []
        for field, val in updates.items():
            col = col_map[field]
            if field in ("enabled", "kev_only"):
                val = 1 if val else 0
            elif col.endswith("_json"):
                val = json.dumps(val or [])
            elif isinstance(val, str):
                val = val.strip() or None if field == "webhook_url" else val.strip()
            set_clauses.append(f"{col} = ?")
            params.append(val)

        params.append(rule_id)
        with self.connect() as conn:
            conn.execute(f"UPDATE alert_rules SET {', '.join(set_clauses)} WHERE id = ?", params)
        return self.get_alert_rule(rule_id)

    def delete_alert_rule(self, rule_id: int) -> bool:
        with self.connect() as conn:
            cur = conn.execute("DELETE FROM alert_rules WHERE id = ?", (rule_id,))
            return cur.rowcount > 0

    def _row_to_alert_event(self, row: sqlite3.Row) -> AlertEventOut:
        return AlertEventOut(
            id=row["id"],
            rule_id=row["rule_id"],
            rule_name=row["rule_name"],
            cluster_id=row["cluster_id"],
            cluster_key=row["cluster_key"],
            cluster_title=row["cluster_title"],
            primary_attack_vector=row["primary_attack_vector"],
            severity_tier=row["severity_tier"],
            priority_score=float(row["priority_score"]),
            max_cvss=row["max_cvss"],
            max_epss=row["max_epss"],
            has_kev=bool(row["has_kev"]),
            cves=json.loads(row["cves_json"] or "[]"),
            matched_reasons=json.loads(row["matched_reasons_json"] or "[]"),
            acknowledged=bool(row["acknowledged"]),
            notified=bool(row["notified"]),
            created_at=row["created_at"],
        )

    def record_alert_event(
        self,
        *,
        rule_id: int,
        cluster: ClusterOut,
        matched_reasons: list[str],
        notified: bool = False,
    ) -> tuple[AlertEventOut | None, bool]:
        """Insert a deduplicated alert event for (rule_id, cluster_key). Returns (event, is_new)."""
        now = utc_now_iso()
        with self.connect() as conn:
            existing = conn.execute(
                "SELECT id FROM alert_events WHERE rule_id = ? AND cluster_key = ?",
                (rule_id, cluster.cluster_key),
            ).fetchone()
            if existing:
                conn.execute(
                    "UPDATE alert_events SET cluster_id = ?, priority_score = ? WHERE id = ?",
                    (cluster.id, cluster.priority_score, existing["id"]),
                )
                return None, False

            cur = conn.execute(
                """
                INSERT INTO alert_events
                (rule_id, cluster_id, cluster_key, cluster_title, primary_attack_vector,
                 severity_tier, priority_score, max_cvss, max_epss, has_kev,
                 cves_json, matched_reasons_json, acknowledged, notified, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)
                """,
                (
                    rule_id,
                    cluster.id,
                    cluster.cluster_key,
                    cluster.title,
                    cluster.primary_attack_vector,
                    cluster.severity_tier,
                    cluster.priority_score,
                    cluster.max_cvss,
                    cluster.max_epss,
                    1 if cluster.has_kev else 0,
                    json.dumps(cluster.cves),
                    json.dumps(matched_reasons),
                    1 if notified else 0,
                    now,
                ),
            )
            event_id = int(cur.lastrowid)
            conn.execute(
                """
                UPDATE alert_rules
                SET trigger_count = trigger_count + 1, last_triggered_at = ?
                WHERE id = ?
                """,
                (now, rule_id),
            )
            row = conn.execute(
                """
                SELECT e.*, r.name AS rule_name
                FROM alert_events e
                JOIN alert_rules r ON r.id = e.rule_id
                WHERE e.id = ?
                """,
                (event_id,),
            ).fetchone()
            return (self._row_to_alert_event(row) if row else None), True

    def mark_alert_notified(self, event_id: int) -> None:
        with self.connect() as conn:
            conn.execute("UPDATE alert_events SET notified = 1 WHERE id = ?", (event_id,))

    def list_alert_events(
        self,
        *,
        unacknowledged_only: bool = False,
        rule_id: int | None = None,
        user_id: int | None = None,
        limit: int = 100,
    ) -> list[AlertEventOut]:
        clauses: list[str] = []
        params: list[Any] = []
        if unacknowledged_only:
            clauses.append("e.acknowledged = 0")
        if rule_id is not None:
            clauses.append("e.rule_id = ?")
            params.append(rule_id)
        if user_id is not None:
            clauses.append("(r.owner_user_id IS NULL OR r.owner_user_id = ?)")
            params.append(user_id)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(limit)
        with self.connect() as conn:
            rows = conn.execute(
                f"""
                SELECT e.*, r.name AS rule_name
                FROM alert_events e
                JOIN alert_rules r ON r.id = e.rule_id
                {where}
                ORDER BY e.acknowledged ASC, e.priority_score DESC, e.created_at DESC
                LIMIT ?
                """,
                params,
            ).fetchall()
            return [self._row_to_alert_event(r) for r in rows]

    def acknowledge_alert_event(self, event_id: int, *, user_id: int | None = None) -> bool:
        with self.connect() as conn:
            if user_id is not None:
                cur = conn.execute(
                    """
                    UPDATE alert_events SET acknowledged = 1
                    WHERE id = ? AND rule_id IN (
                        SELECT id FROM alert_rules WHERE owner_user_id IS NULL OR owner_user_id = ?
                    )
                    """,
                    (event_id, user_id),
                )
            else:
                cur = conn.execute("UPDATE alert_events SET acknowledged = 1 WHERE id = ?", (event_id,))
            return cur.rowcount > 0

    def acknowledge_all_alerts(self, *, user_id: int | None = None) -> int:
        with self.connect() as conn:
            if user_id is not None:
                cur = conn.execute(
                    """
                    UPDATE alert_events SET acknowledged = 1
                    WHERE acknowledged = 0 AND rule_id IN (
                        SELECT id FROM alert_rules WHERE owner_user_id IS NULL OR owner_user_id = ?
                    )
                    """,
                    (user_id,),
                )
            else:
                cur = conn.execute("UPDATE alert_events SET acknowledged = 1 WHERE acknowledged = 0")
            return cur.rowcount

    # ---- Users, Sessions, MFA & OAuth State ----

    def _row_to_user(self, row: sqlite3.Row) -> UserOut:
        return UserOut(
            id=row["id"],
            email=row["email"],
            display_name=row["display_name"],
            role=row["role"],
            auth_provider=row["auth_provider"],
            mfa_enabled=bool(row["mfa_enabled"]),
            is_active=bool(row["is_active"]),
            created_at=row["created_at"],
            last_login_at=row["last_login_at"],
        )

    def count_users(self) -> int:
        with self.connect() as conn:
            return int(conn.execute("SELECT COUNT(*) FROM users").fetchone()[0])

    def list_users(self) -> list[UserOut]:
        with self.connect() as conn:
            rows = conn.execute("SELECT * FROM users ORDER BY created_at ASC").fetchall()
            return [self._row_to_user(r) for r in rows]

    def get_user_row(self, user_id: int) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
            return dict(row) if row else None

    def get_user_row_by_email(self, email: str) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT * FROM users WHERE lower(email) = lower(?)", (email.strip(),)
            ).fetchone()
            return dict(row) if row else None

    def get_user_row_by_okta_sub(self, okta_sub: str) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM users WHERE okta_sub = ?", (okta_sub,)).fetchone()
            return dict(row) if row else None

    def get_user(self, user_id: int) -> UserOut | None:
        row = self.get_user_row(user_id)
        if not row:
            return None
        return UserOut(
            id=row["id"],
            email=row["email"],
            display_name=row["display_name"],
            role=row["role"],
            auth_provider=row["auth_provider"],
            mfa_enabled=bool(row["mfa_enabled"]),
            is_active=bool(row["is_active"]),
            created_at=row["created_at"],
            last_login_at=row["last_login_at"],
        )

    def create_user(
        self,
        *,
        email: str,
        display_name: str,
        role: str = "analyst",
        auth_provider: str = "local",
        password_hash: str | None = None,
        okta_sub: str | None = None,
    ) -> UserOut:
        now = utc_now_iso()
        with self.connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO users
                (email, display_name, role, auth_provider, okta_sub, password_hash, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    email.strip().lower(),
                    display_name.strip(),
                    role,
                    auth_provider,
                    okta_sub,
                    password_hash,
                    now,
                ),
            )
            uid = int(cur.lastrowid)
        user = self.get_user(uid)
        assert user is not None
        return user

    def update_user_fields(self, user_id: int, **fields: Any) -> UserOut | None:
        if not fields:
            return self.get_user(user_id)
        allowed = {
            "display_name",
            "role",
            "auth_provider",
            "okta_sub",
            "password_hash",
            "mfa_enabled",
            "mfa_secret_enc",
            "mfa_pending_secret_enc",
            "mfa_last_step",
            "recovery_codes_json",
            "is_active",
            "last_login_at",
        }
        set_clauses: list[str] = []
        params: list[Any] = []
        for k, v in fields.items():
            if k not in allowed:
                continue
            if k in ("mfa_enabled", "is_active") and isinstance(v, bool):
                v = 1 if v else 0
            set_clauses.append(f"{k} = ?")
            params.append(v)
        if not set_clauses:
            return self.get_user(user_id)
        params.append(user_id)
        with self.connect() as conn:
            conn.execute(f"UPDATE users SET {', '.join(set_clauses)} WHERE id = ?", params)
        return self.get_user(user_id)

    def create_session(
        self,
        *,
        user_id: int,
        token_hash: str,
        auth_method: str,
        mfa_verified: bool,
        ip_address: str | None,
        user_agent: str | None,
        expires_at: str,
    ) -> SessionOut:
        now = utc_now_iso()
        with self.connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO user_sessions
                (user_id, token_hash, auth_method, mfa_verified, ip_address, user_agent,
                 created_at, last_seen_at, expires_at, revoked)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
                """,
                (
                    user_id,
                    token_hash,
                    auth_method,
                    1 if mfa_verified else 0,
                    ip_address,
                    (user_agent or "")[:240],
                    now,
                    now,
                    expires_at,
                ),
            )
            sid = int(cur.lastrowid)
            conn.execute("UPDATE users SET last_login_at = ? WHERE id = ?", (now, user_id))
            row = conn.execute("SELECT * FROM user_sessions WHERE id = ?", (sid,)).fetchone()
        return self._row_to_session(row, current_session_id=sid)

    def _row_to_session(self, row: sqlite3.Row, *, current_session_id: int | None = None) -> SessionOut:
        return SessionOut(
            id=row["id"],
            user_id=row["user_id"],
            auth_method=row["auth_method"],
            mfa_verified=bool(row["mfa_verified"]),
            ip_address=row["ip_address"],
            user_agent=row["user_agent"],
            is_current=(current_session_id is not None and row["id"] == current_session_id),
            created_at=row["created_at"],
            last_seen_at=row["last_seen_at"],
            expires_at=row["expires_at"],
        )

    def get_active_session_by_token_hash(self, token_hash: str) -> tuple[UserOut, SessionOut] | None:
        now = utc_now_iso()
        with self.connect() as conn:
            row = conn.execute(
                """
                SELECT s.*, u.email, u.display_name, u.role, u.auth_provider,
                       u.mfa_enabled, u.is_active, u.created_at AS u_created_at, u.last_login_at
                FROM user_sessions s
                JOIN users u ON u.id = s.user_id
                WHERE s.token_hash = ? AND s.revoked = 0 AND s.expires_at > ? AND u.is_active = 1
                """,
                (token_hash, now),
            ).fetchone()
            if not row:
                return None
            conn.execute("UPDATE user_sessions SET last_seen_at = ? WHERE id = ?", (now, row["id"]))
            user = UserOut(
                id=row["user_id"],
                email=row["email"],
                display_name=row["display_name"],
                role=row["role"],
                auth_provider=row["auth_provider"],
                mfa_enabled=bool(row["mfa_enabled"]),
                is_active=bool(row["is_active"]),
                created_at=row["u_created_at"],
                last_login_at=row["last_login_at"],
            )
            sess = self._row_to_session(row, current_session_id=row["id"])
            return user, sess

    def list_user_sessions(
        self,
        user_id: int,
        *,
        current_session_id: int | None = None,
    ) -> list[SessionOut]:
        now = utc_now_iso()
        with self.connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM user_sessions
                WHERE user_id = ? AND revoked = 0 AND expires_at > ?
                ORDER BY last_seen_at DESC
                """,
                (user_id, now),
            ).fetchall()
            return [self._row_to_session(r, current_session_id=current_session_id) for r in rows]

    def revoke_session(self, session_id: int, *, user_id: int | None = None) -> bool:
        with self.connect() as conn:
            if user_id is not None:
                cur = conn.execute(
                    "UPDATE user_sessions SET revoked = 1 WHERE id = ? AND user_id = ?",
                    (session_id, user_id),
                )
            else:
                cur = conn.execute("UPDATE user_sessions SET revoked = 1 WHERE id = ?", (session_id,))
            return cur.rowcount > 0

    def revoke_other_sessions(self, user_id: int, *, keep_session_id: int | None = None) -> int:
        with self.connect() as conn:
            if keep_session_id is not None:
                cur = conn.execute(
                    "UPDATE user_sessions SET revoked = 1 WHERE user_id = ? AND id != ? AND revoked = 0",
                    (user_id, keep_session_id),
                )
            else:
                cur = conn.execute(
                    "UPDATE user_sessions SET revoked = 1 WHERE user_id = ? AND revoked = 0",
                    (user_id,),
                )
            return cur.rowcount

    def create_mfa_challenge(
        self,
        *,
        user_id: int,
        token_hash: str,
        auth_method: str,
        ip_address: str | None,
        user_agent: str | None,
        expires_at: str,
    ) -> None:
        now = utc_now_iso()
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO mfa_challenges
                (user_id, token_hash, auth_method, ip_address, user_agent, created_at, expires_at, used)
                VALUES (?, ?, ?, ?, ?, ?, ?, 0)
                """,
                (user_id, token_hash, auth_method, ip_address, (user_agent or "")[:240], now, expires_at),
            )

    def get_mfa_challenge(self, token_hash: str) -> dict[str, Any] | None:
        now = utc_now_iso()
        with self.connect() as conn:
            row = conn.execute(
                "SELECT * FROM mfa_challenges WHERE token_hash = ? AND used = 0 AND expires_at > ?",
                (token_hash, now),
            ).fetchone()
            return dict(row) if row else None

    def mark_mfa_challenge_used(self, challenge_id: int) -> None:
        with self.connect() as conn:
            conn.execute("UPDATE mfa_challenges SET used = 1 WHERE id = ?", (challenge_id,))

    def store_oauth_state(
        self,
        *,
        state_hash: str,
        nonce: str,
        code_verifier: str,
        redirect_uri: str,
        expires_at: str,
    ) -> None:
        now = utc_now_iso()
        with self.connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO oauth_states
                (state_hash, nonce, code_verifier, redirect_uri, created_at, expires_at, used)
                VALUES (?, ?, ?, ?, ?, ?, 0)
                """,
                (state_hash, nonce, code_verifier, redirect_uri, now, expires_at),
            )

    def consume_oauth_state(self, state_hash: str) -> dict[str, Any] | None:
        now = utc_now_iso()
        with self.connect() as conn:
            row = conn.execute(
                "SELECT * FROM oauth_states WHERE state_hash = ? AND used = 0 AND expires_at > ?",
                (state_hash, now),
            ).fetchone()
            if not row:
                return None
            conn.execute("UPDATE oauth_states SET used = 1 WHERE state_hash = ?", (state_hash,))
            return dict(row)

    # ---- Org Watch Profile (Monitored Domains, Sectors & Peer Keywords) ----

    def get_org_watch_profile(self) -> OrgWatchProfileOut:
        raw = self.get_meta("org_watch_profile")
        if not raw:
            return OrgWatchProfileOut(
                org_domains=["corp.example"],
                sectors=["Technology", "Financial", "Telecommunications"],
                peer_keywords=["SaaS", "Cloud", "Fintech"],
                updated_at=None,
            )
        try:
            parsed = json.loads(raw)
        except Exception:
            parsed = {}
        return OrgWatchProfileOut(
            org_domains=[str(d).strip().lower() for d in parsed.get("org_domains", []) if str(d).strip()],
            sectors=[str(s).strip() for s in parsed.get("sectors", []) if str(s).strip()],
            peer_keywords=[str(k).strip() for k in parsed.get("peer_keywords", []) if str(k).strip()],
            updated_at=parsed.get("updated_at"),
        )

    def update_org_watch_profile(self, payload: OrgWatchProfileUpdate) -> OrgWatchProfileOut:
        curr = self.get_org_watch_profile()
        now = utc_now_iso()
        updated = OrgWatchProfileOut(
            org_domains=(
                [d.strip().lower() for d in payload.org_domains if d.strip()]
                if payload.org_domains is not None
                else curr.org_domains
            ),
            sectors=(
                [s.strip() for s in payload.sectors if s.strip()]
                if payload.sectors is not None
                else curr.sectors
            ),
            peer_keywords=(
                [k.strip() for k in payload.peer_keywords if k.strip()]
                if payload.peer_keywords is not None
                else curr.peer_keywords
            ),
            updated_at=now,
        )
        self.set_meta("org_watch_profile", json.dumps(updated.model_dump()))
        return updated

    # ---- Multi-Client Organization Profiles ----

    @staticmethod
    def _clean_profile_list(items: list[str] | None) -> list[str]:
        if not items:
            return []
        out: list[str] = []
        seen: set[str] = set()
        for item in items:
            val = str(item or "").strip()
            if val and val.lower() not in seen:
                seen.add(val.lower())
                out.append(val)
        return out

    @staticmethod
    def _row_to_client_profile(row: sqlite3.Row) -> ClientProfileOut:
        return ClientProfileOut(
            id=row["id"],
            name=row["name"],
            description=row["description"] or "",
            sectors=json.loads(row["sectors_json"] or "[]"),
            countries=json.loads(row["countries_json"] or "[]"),
            vendors=json.loads(row["vendors_json"] or "[]"),
            products=json.loads(row["products_json"] or "[]"),
            domains=json.loads(row["domains_json"] or "[]"),
            keywords=json.loads(row["keywords_json"] or "[]"),
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )

    def list_client_profiles(self) -> list[ClientProfileOut]:
        with self.connect() as conn:
            rows = conn.execute("SELECT * FROM client_profiles ORDER BY name ASC").fetchall()
            return [self._row_to_client_profile(r) for r in rows]

    def get_client_profile(self, profile_id: int) -> ClientProfileOut | None:
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM client_profiles WHERE id = ?", (profile_id,)).fetchone()
            return self._row_to_client_profile(row) if row else None

    def create_client_profile(self, payload: ClientProfileCreate) -> ClientProfileOut:
        now = utc_now_iso()
        with self.connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO client_profiles
                (name, description, sectors_json, countries_json, vendors_json,
                 products_json, domains_json, keywords_json, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    payload.name.strip(),
                    payload.description.strip(),
                    json.dumps(self._clean_profile_list(payload.sectors)),
                    json.dumps(self._clean_profile_list(payload.countries)),
                    json.dumps(self._clean_profile_list(payload.vendors)),
                    json.dumps(self._clean_profile_list(payload.products)),
                    json.dumps([d.lower() for d in self._clean_profile_list(payload.domains)]),
                    json.dumps(self._clean_profile_list(payload.keywords)),
                    now,
                    now,
                ),
            )
            row = conn.execute("SELECT * FROM client_profiles WHERE id = ?", (cur.lastrowid,)).fetchone()
            assert row is not None
            return self._row_to_client_profile(row)

    def update_client_profile(self, profile_id: int, payload: ClientProfileUpdate) -> ClientProfileOut | None:
        existing = self.get_client_profile(profile_id)
        if not existing:
            return None
        now = utc_now_iso()
        with self.connect() as conn:
            conn.execute(
                """
                UPDATE client_profiles SET
                    name = ?,
                    description = ?,
                    sectors_json = ?,
                    countries_json = ?,
                    vendors_json = ?,
                    products_json = ?,
                    domains_json = ?,
                    keywords_json = ?,
                    updated_at = ?
                WHERE id = ?
                """,
                (
                    payload.name.strip() if payload.name is not None else existing.name,
                    payload.description.strip() if payload.description is not None else existing.description,
                    json.dumps(self._clean_profile_list(payload.sectors) if payload.sectors is not None else existing.sectors),
                    json.dumps(self._clean_profile_list(payload.countries) if payload.countries is not None else existing.countries),
                    json.dumps(self._clean_profile_list(payload.vendors) if payload.vendors is not None else existing.vendors),
                    json.dumps(self._clean_profile_list(payload.products) if payload.products is not None else existing.products),
                    json.dumps(
                        [d.lower() for d in self._clean_profile_list(payload.domains)]
                        if payload.domains is not None
                        else existing.domains
                    ),
                    json.dumps(self._clean_profile_list(payload.keywords) if payload.keywords is not None else existing.keywords),
                    now,
                    profile_id,
                ),
            )
            row = conn.execute("SELECT * FROM client_profiles WHERE id = ?", (profile_id,)).fetchone()
            return self._row_to_client_profile(row) if row else None

    def delete_client_profile(self, profile_id: int) -> bool:
        with self.connect() as conn:
            cur = conn.execute("DELETE FROM client_profiles WHERE id = ?", (profile_id,))
            return (cur.rowcount or 0) > 0

    # ---- Expiring IOCs (Pyramid of Pain + TTL) ----

    @staticmethod
    def _row_to_ioc(row: sqlite3.Row, now_iso: str) -> IOCOut:
        keys = set(row.keys())
        ioc_type = row["ioc_type"]
        level, label = IOC_PYRAMID_LEVEL.get(ioc_type, (1, "Indicator"))
        raw_status = row["status"]
        expires_at = row["expires_at"]
        is_expired = raw_status == "expired" or (raw_status == "active" and expires_at <= now_iso)
        eff_status = "revoked" if raw_status == "revoked" else ("expired" if is_expired else "active")
        enrichment_raw = row["enrichment_json"] if "enrichment_json" in keys else "{}"
        try:
            enrichment = json.loads(enrichment_raw or "{}")
            if not isinstance(enrichment, dict):
                enrichment = {}
        except Exception:
            enrichment = {}
        corr_raw: list[str] = []
        if "corroborating_sources_json" in row.keys():
            try:
                corr_raw = json.loads(row["corroborating_sources_json"] or "[]")
            except Exception:
                corr_raw = []
        corr_sources = list(dict.fromkeys([row["source_name"], *(s for s in corr_raw if s)]))
        return IOCOut(
            id=row["id"],
            ioc_type=ioc_type,
            value=row["value"],
            confidence=row["confidence"],
            pyramid_level=level,
            pyramid_label=label,
            malware_family=row["malware_family"],
            threat_actor=row["threat_actor"],
            attack_vector=row["attack_vector"],
            mitre_techniques=json.loads(row["mitre_techniques_json"] or "[]"),
            source_name=row["source_name"],
            corroborating_sources=corr_sources,
            corroboration_count=len(corr_sources),
            reference_url=row["reference_url"],
            cluster_id=row["cluster_id"],
            tags=json.loads(row["tags_json"] or "[]"),
            first_seen_at=row["first_seen_at"],
            last_seen_at=row["last_seen_at"],
            expires_at=expires_at,
            ttl_days=row["ttl_days"],
            status=eff_status,  # type: ignore[arg-type]
            is_expired=is_expired,
            enrichment=enrichment,
        )

    def update_ioc_enrichment(
        self,
        ioc_id: int,
        enrichment: dict[str, Any],
        *,
        add_tags: list[str] | None = None,
        add_mitre: list[str] | None = None,
    ) -> None:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT enrichment_json, tags_json, mitre_techniques_json FROM iocs WHERE id = ?",
                (ioc_id,),
            ).fetchone()
            if not row:
                return
            try:
                existing = json.loads(row["enrichment_json"] or "{}")
                if not isinstance(existing, dict):
                    existing = {}
            except Exception:
                existing = {}
            existing.update(enrichment)
            tags = sorted(set(json.loads(row["tags_json"] or "[]")) | set(add_tags or []))
            mitre = sorted(set(json.loads(row["mitre_techniques_json"] or "[]")) | set(add_mitre or []))
            conn.execute(
                "UPDATE iocs SET enrichment_json = ?, tags_json = ?, mitre_techniques_json = ? WHERE id = ?",
                (json.dumps(existing), json.dumps(tags), json.dumps(mitre), ioc_id),
            )

    def upsert_ioc(self, payload: IOCCreate) -> IOCOut:
        now_dt = datetime.now(timezone.utc).replace(microsecond=0)
        now_iso = now_dt.isoformat().replace("+00:00", "Z")
        norm_val = payload.value.strip()
        if payload.ioc_type in ("sha256", "md5", "sha1", "ja3", "domain"):
            norm_val = norm_val.lower()
        ttl = payload.ttl_days if payload.ttl_days is not None else IOC_DEFAULT_TTL_DAYS.get(payload.ioc_type, 14)
        first_seen = payload.first_seen_at or now_iso
        if payload.expires_at:
            expires_at = payload.expires_at
        else:
            try:
                base_dt = datetime.fromisoformat(first_seen.replace("Z", "+00:00"))
            except Exception:
                base_dt = now_dt
            expires_at = (base_dt + timedelta(days=ttl)).replace(microsecond=0).isoformat().replace("+00:00", "Z")
        status = "expired" if expires_at <= now_iso else "active"

        with self.connect() as conn:
            existing = conn.execute(
                "SELECT * FROM iocs WHERE ioc_type = ? AND value = ?",
                (payload.ioc_type, norm_val),
            ).fetchone()
            if existing:
                merged_tags = sorted(set(json.loads(existing["tags_json"] or "[]")) | set(payload.tags))
                merged_mitre = sorted(
                    set(json.loads(existing["mitre_techniques_json"] or "[]")) | set(payload.mitre_techniques)
                )
                prev_corr = (
                    json.loads(existing["corroborating_sources_json"] or "[]")
                    if "corroborating_sources_json" in existing.keys()
                    else []
                )
                merged_corr = list(dict.fromkeys([existing["source_name"], *prev_corr, payload.source_name]))
                # Slight confidence boost when corroborated across multiple distinct feeds
                corr_bonus = min(15, max(0, len(merged_corr) - 1) * 5)
                new_conf = min(100, max(existing["confidence"], payload.confidence) + (corr_bonus if payload.source_name not in prev_corr and payload.source_name != existing["source_name"] else 0))
                new_exp = max(existing["expires_at"], expires_at)
                new_status = existing["status"]
                if new_status != "revoked":
                    new_status = "expired" if new_exp <= now_iso else "active"
                conn.execute(
                    """
                    UPDATE iocs SET
                        confidence = ?,
                        malware_family = COALESCE(?, malware_family),
                        threat_actor = COALESCE(?, threat_actor),
                        attack_vector = COALESCE(?, attack_vector),
                        mitre_techniques_json = ?,
                        corroborating_sources_json = ?,
                        reference_url = COALESCE(?, reference_url),
                        cluster_id = COALESCE(?, cluster_id),
                        tags_json = ?,
                        last_seen_at = ?,
                        expires_at = ?,
                        ttl_days = ?,
                        status = ?
                    WHERE id = ?
                    """,
                    (
                        new_conf,
                        payload.malware_family,
                        payload.threat_actor,
                        payload.attack_vector,
                        json.dumps(merged_mitre),
                        json.dumps(merged_corr),
                        payload.reference_url,
                        payload.cluster_id,
                        json.dumps(merged_tags),
                        now_iso,
                        new_exp,
                        ttl,
                        new_status,
                        existing["id"],
                    ),
                )
                row = conn.execute("SELECT * FROM iocs WHERE id = ?", (existing["id"],)).fetchone()
            else:
                cur = conn.execute(
                    """
                    INSERT INTO iocs (
                        ioc_type, value, confidence, malware_family, threat_actor, attack_vector,
                        mitre_techniques_json, source_name, corroborating_sources_json, reference_url,
                        cluster_id, tags_json, first_seen_at, last_seen_at, expires_at, ttl_days, status
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        payload.ioc_type,
                        norm_val,
                        payload.confidence,
                        payload.malware_family,
                        payload.threat_actor,
                        payload.attack_vector,
                        json.dumps(sorted(set(payload.mitre_techniques))),
                        payload.source_name,
                        json.dumps([payload.source_name]),
                        payload.reference_url,
                        payload.cluster_id,
                        json.dumps(sorted(set(payload.tags))),
                        first_seen,
                        now_iso,
                        expires_at,
                        ttl,
                        status,
                    ),
                )
                row = conn.execute("SELECT * FROM iocs WHERE id = ?", (cur.lastrowid,)).fetchone()
            assert row is not None
            return self._row_to_ioc(row, now_iso)

    def link_iocs_to_clusters(self) -> int:
        """Link unlinked active IOCs to matching clusters via reference_url -> article.cluster_id or CVE tags."""
        linked = 0
        with self.connect() as conn:
            # 1. Exact article URL -> cluster_id lookup (links all blog-extracted IOCs directly to parent cluster)
            url_to_cluster: dict[str, int] = {}
            for row in conn.execute(
                "SELECT url, cluster_id FROM articles WHERE cluster_id IS NOT NULL"
            ).fetchall():
                cu = canonicalize_article_url(row["url"])
                if cu:
                    url_to_cluster[cu] = int(row["cluster_id"])

            # 2. CVE -> newest highest-priority cluster lookup
            cve_to_cluster: dict[str, int] = {}
            for row in conn.execute(
                "SELECT id, cves_json FROM clusters ORDER BY priority_score DESC, last_seen DESC"
            ).fetchall():
                cid = int(row["id"])
                for cve in json.loads(row["cves_json"] or "[]"):
                    cve_to_cluster.setdefault(str(cve).upper(), cid)

            for ioc_row in conn.execute(
                "SELECT id, reference_url, tags_json FROM iocs WHERE status = 'active' AND cluster_id IS NULL"
            ).fetchall():
                target_cid: int | None = None
                if ioc_row["reference_url"]:
                    cu = canonicalize_article_url(ioc_row["reference_url"])
                    target_cid = url_to_cluster.get(cu)
                if target_cid is None:
                    try:
                        tags = json.loads(ioc_row["tags_json"] or "[]")
                    except Exception:
                        tags = []
                    for t in tags:
                        tu = str(t).upper()
                        if tu.startswith("CVE-") and tu in cve_to_cluster:
                            target_cid = cve_to_cluster[tu]
                            break
                if target_cid is not None:
                    conn.execute(
                        "UPDATE iocs SET cluster_id = ? WHERE id = ?",
                        (target_cid, ioc_row["id"]),
                    )
                    linked += 1
        return linked

    def expire_stale_iocs(self) -> int:
        now_iso = utc_now_iso()
        with self.connect() as conn:
            cur = conn.execute(
                "UPDATE iocs SET status = 'expired' WHERE status = 'active' AND expires_at <= ?",
                (now_iso,),
            )
            return cur.rowcount

    def list_iocs(
        self,
        *,
        ioc_type: str | None = None,
        include_expired: bool = False,
        min_confidence: int | None = None,
        search: str | None = None,
        cluster_id: int | None = None,
        limit: int = 200,
    ) -> list[IOCOut]:
        now_iso = utc_now_iso()
        self.expire_stale_iocs()
        clauses: list[str] = []
        params: list[Any] = []
        if not include_expired:
            clauses.append("status = 'active' AND expires_at > ?")
            params.append(now_iso)
        if ioc_type:
            clauses.append("ioc_type = ?")
            params.append(ioc_type)
        if min_confidence is not None:
            clauses.append("confidence >= ?")
            params.append(min_confidence)
        if cluster_id is not None:
            clauses.append("cluster_id = ?")
            params.append(cluster_id)
        if search:
            like = f"%{search.strip()}%"
            clauses.append(
                "(value LIKE ? OR malware_family LIKE ? OR threat_actor LIKE ? OR source_name LIKE ? OR tags_json LIKE ?)"
            )
            params.extend([like, like, like, like, like])
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self.connect() as conn:
            rows = conn.execute(
                f"SELECT * FROM iocs {where_sql} ORDER BY CASE status WHEN 'active' THEN 0 WHEN 'expired' THEN 1 ELSE 2 END, confidence DESC, last_seen_at DESC LIMIT ?",
                (*params, limit),
            ).fetchall()
        return [self._row_to_ioc(r, now_iso) for r in rows]

    def list_active_iocs_for_cluster(self, cluster: ClusterOut, *, limit: int = 30) -> list[IOCOut]:
        """Return active, non-expired IOCs linked directly to cluster or matching its threat actors/malware/CVEs."""
        now_iso = utc_now_iso()
        self.expire_stale_iocs()
        all_active = self.list_iocs(include_expired=False, limit=300)
        actors_lower = {a.lower() for a in cluster.threat_actors}
        cves_lower = {c.lower() for c in cluster.cves}
        title_lower = f"{cluster.title} {cluster.summary}".lower()
        matched: list[IOCOut] = []
        for ioc in all_active:
            if ioc.cluster_id == cluster.id:
                matched.append(ioc)
                continue
            fam = (ioc.malware_family or "").lower()
            act = (ioc.threat_actor or "").lower()
            tags = {t.lower() for t in ioc.tags}
            if (act and act in actors_lower) or (fam and (fam in actors_lower or fam in title_lower)):
                matched.append(ioc)
                continue
            if cves_lower and cves_lower.intersection(tags):
                matched.append(ioc)
        return matched[:limit]

    def update_ioc_status(self, ioc_id: int, status: str) -> IOCOut | None:
        now_iso = utc_now_iso()
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM iocs WHERE id = ?", (ioc_id,)).fetchone()
            if not row:
                return None
            if status == "active":
                new_exp = (datetime.now(timezone.utc) + timedelta(days=max(row["ttl_days"], 7))).replace(microsecond=0).isoformat().replace("+00:00", "Z")
                conn.execute("UPDATE iocs SET status = 'active', expires_at = ?, last_seen_at = ? WHERE id = ?", (new_exp, now_iso, ioc_id))
            else:
                conn.execute("UPDATE iocs SET status = ? WHERE id = ?", (status, ioc_id))
            updated = conn.execute("SELECT * FROM iocs WHERE id = ?", (ioc_id,)).fetchone()
            return self._row_to_ioc(updated, now_iso) if updated else None

    def delete_ioc(self, ioc_id: int) -> bool:
        with self.connect() as conn:
            cur = conn.execute("DELETE FROM iocs WHERE id = ?", (ioc_id,))
            return cur.rowcount > 0

    # ---- Ransomware Leak-Site Victims ----

    def upsert_ransomware_victim(self, payload: RansomwareVictimCreate) -> RansomwareVictimOut:
        now_iso = utc_now_iso()
        discovered = payload.discovered_at or now_iso
        with self.connect() as conn:
            existing = conn.execute(
                "SELECT * FROM ransomware_victims WHERE group_name = ? AND victim_name = ?",
                (payload.group_name.strip(), payload.victim_name.strip()),
            ).fetchone()
            if existing:
                conn.execute(
                    """
                    UPDATE ransomware_victims SET
                        sector = CASE WHEN ? != 'Unknown' THEN ? ELSE sector END,
                        country = COALESCE(?, country),
                        website = COALESCE(?, website),
                        post_title = COALESCE(?, post_title),
                        published_at = COALESCE(?, published_at),
                        source_url = COALESCE(?, source_url),
                        description = CASE WHEN length(?) > length(description) THEN ? ELSE description END,
                        tags_json = ?
                    WHERE id = ?
                    """,
                    (
                        payload.sector,
                        payload.sector,
                        payload.country,
                        payload.website,
                        payload.post_title,
                        payload.published_at,
                        payload.source_url,
                        payload.description,
                        payload.description,
                        json.dumps(sorted(set(json.loads(existing["tags_json"] or "[]")) | set(payload.tags))),
                        existing["id"],
                    ),
                )
                row = conn.execute("SELECT * FROM ransomware_victims WHERE id = ?", (existing["id"],)).fetchone()
            else:
                cur = conn.execute(
                    """
                    INSERT INTO ransomware_victims (
                        victim_name, group_name, sector, country, website, post_title,
                        discovered_at, published_at, source_url, description, tags_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        payload.victim_name.strip(),
                        payload.group_name.strip(),
                        payload.sector.strip() or "Unknown",
                        payload.country,
                        payload.website,
                        payload.post_title,
                        discovered,
                        payload.published_at,
                        payload.source_url,
                        payload.description,
                        json.dumps(sorted(set(payload.tags))),
                    ),
                )
                row = conn.execute("SELECT * FROM ransomware_victims WHERE id = ?", (cur.lastrowid,)).fetchone()
            assert row is not None
            return self._row_to_victim(row, self.get_org_watch_profile())

    @staticmethod
    def _row_to_victim(row: sqlite3.Row, profile: OrgWatchProfileOut) -> RansomwareVictimOut:
        sector_lower = (row["sector"] or "").lower()
        hay = f"{row['victim_name']} {row['sector']} {row['description']} {row['website'] or ''}".lower()
        sector_match = any(s.lower() in sector_lower or sector_lower in s.lower() for s in profile.sectors if s)
        peer_match = any(k.lower() in hay for k in profile.peer_keywords if k)
        domain_match = any(d.lower() in hay for d in profile.org_domains if d)
        return RansomwareVictimOut(
            id=row["id"],
            victim_name=row["victim_name"],
            group_name=row["group_name"],
            sector=row["sector"],
            country=row["country"],
            website=row["website"],
            post_title=row["post_title"],
            discovered_at=row["discovered_at"],
            published_at=row["published_at"],
            source_url=row["source_url"],
            description=row["description"],
            tags=json.loads(row["tags_json"] or "[]"),
            matches_org_profile=bool(sector_match or peer_match or domain_match),
        )

    def list_ransomware_victims(
        self,
        *,
        sector: str | None = None,
        group_name: str | None = None,
        profile_only: bool = False,
        search: str | None = None,
        limit: int = 120,
    ) -> list[RansomwareVictimOut]:
        profile = self.get_org_watch_profile()
        clauses: list[str] = []
        params: list[Any] = []
        if sector:
            clauses.append("lower(sector) LIKE ?")
            params.append(f"%{sector.strip().lower()}%")
        if group_name:
            clauses.append("lower(group_name) = ?")
            params.append(group_name.strip().lower())
        if search:
            like = f"%{search.strip()}%"
            clauses.append("(victim_name LIKE ? OR group_name LIKE ? OR sector LIKE ? OR description LIKE ?)")
            params.extend([like, like, like, like])
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self.connect() as conn:
            rows = conn.execute(
                f"SELECT * FROM ransomware_victims {where_sql} ORDER BY discovered_at DESC LIMIT ?",
                (*params, limit),
            ).fetchall()
        out = [self._row_to_victim(r, profile) for r in rows]
        if profile_only:
            out = [v for v in out if v.matches_org_profile]
        return out

    # ---- IAB Listings & Infostealer Domain Mentions ----

    def create_exposure_mention(self, payload: ExposureMentionCreate) -> ExposureMentionOut:
        observed = payload.observed_at or utc_now_iso()
        with self.connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO exposure_mentions (
                    mention_type, matched_domain, source_name, actor_or_stealer, access_type,
                    severity, confidence, summary, reference_url, observed_at, status, tags_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', ?)
                """,
                (
                    payload.mention_type,
                    payload.matched_domain.strip().lower(),
                    payload.source_name,
                    payload.actor_or_stealer,
                    payload.access_type,
                    payload.severity,
                    payload.confidence,
                    payload.summary,
                    payload.reference_url,
                    observed,
                    json.dumps(sorted(set(payload.tags))),
                ),
            )
            row = conn.execute("SELECT * FROM exposure_mentions WHERE id = ?", (cur.lastrowid,)).fetchone()
            assert row is not None
            return self._row_to_exposure(row)

    @staticmethod
    def _row_to_exposure(row: sqlite3.Row) -> ExposureMentionOut:
        return ExposureMentionOut(
            id=row["id"],
            mention_type=row["mention_type"],
            matched_domain=row["matched_domain"],
            source_name=row["source_name"],
            actor_or_stealer=row["actor_or_stealer"],
            access_type=row["access_type"],
            severity=row["severity"],
            confidence=row["confidence"],
            summary=row["summary"],
            reference_url=row["reference_url"],
            observed_at=row["observed_at"],
            status=row["status"],
            tags=json.loads(row["tags_json"] or "[]"),
        )

    def list_exposure_mentions(
        self,
        *,
        mention_type: str | None = None,
        status: str | None = None,
        domain: str | None = None,
        limit: int = 100,
    ) -> list[ExposureMentionOut]:
        clauses: list[str] = []
        params: list[Any] = []
        if mention_type:
            clauses.append("mention_type = ?")
            params.append(mention_type)
        if status:
            clauses.append("status = ?")
            params.append(status)
        if domain:
            clauses.append("lower(matched_domain) LIKE ?")
            params.append(f"%{domain.strip().lower()}%")
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self.connect() as conn:
            rows = conn.execute(
                f"SELECT * FROM exposure_mentions {where_sql} ORDER BY CASE status WHEN 'open' THEN 0 WHEN 'investigating' THEN 1 ELSE 2 END, observed_at DESC LIMIT ?",
                (*params, limit),
            ).fetchall()
        return [self._row_to_exposure(r) for r in rows]

    def update_exposure_status(self, mention_id: int, status: str) -> ExposureMentionOut | None:
        with self.connect() as conn:
            cur = conn.execute("UPDATE exposure_mentions SET status = ? WHERE id = ?", (status, mention_id))
            if cur.rowcount == 0:
                return None
            row = conn.execute("SELECT * FROM exposure_mentions WHERE id = ?", (mention_id,)).fetchone()
            return self._row_to_exposure(row) if row else None

    def get_stats(self, *, user_id: int | None = None) -> StatsOut:
        self.expire_stale_iocs()
        now_iso = utc_now_iso()
        with self.connect() as conn:
            total_sources = conn.execute("SELECT COUNT(*) FROM sources").fetchone()[0]
            enabled_sources = conn.execute("SELECT COUNT(*) FROM sources WHERE enabled = 1").fetchone()[0]
            total_articles = conn.execute("SELECT COUNT(*) FROM articles").fetchone()[0]
            total_clusters = conn.execute("SELECT COUNT(*) FROM clusters").fetchone()[0]
            total_cves = conn.execute("SELECT COUNT(*) FROM cves").fetchone()[0]
            kev_clusters = conn.execute("SELECT COUNT(*) FROM clusters WHERE has_kev = 1").fetchone()[0]
            critical_clusters = conn.execute(
                "SELECT COUNT(*) FROM clusters WHERE severity_tier = 'critical'"
            ).fetchone()[0]
            high_clusters = conn.execute(
                "SELECT COUNT(*) FROM clusters WHERE severity_tier = 'high'"
            ).fetchone()[0]
            active_iocs_count = conn.execute(
                "SELECT COUNT(*) FROM iocs WHERE status = 'active' AND expires_at > ?",
                (now_iso,),
            ).fetchone()[0]
            expired_iocs_count = conn.execute(
                "SELECT COUNT(*) FROM iocs WHERE status = 'expired' OR (status = 'active' AND expires_at <= ?)",
                (now_iso,),
            ).fetchone()[0]
            ransomware_victims_count = conn.execute("SELECT COUNT(*) FROM ransomware_victims").fetchone()[0]
            open_exposures_count = conn.execute(
                "SELECT COUNT(*) FROM exposure_mentions WHERE status != 'resolved'"
            ).fetchone()[0]
            if user_id is not None:
                alert_rules_count = conn.execute(
                    "SELECT COUNT(*) FROM alert_rules WHERE owner_user_id IS NULL OR owner_user_id = ?",
                    (user_id,),
                ).fetchone()[0]
                unack_alerts = conn.execute(
                    """
                    SELECT COUNT(*) FROM alert_events e
                    JOIN alert_rules r ON r.id = e.rule_id
                    WHERE e.acknowledged = 0 AND (r.owner_user_id IS NULL OR r.owner_user_id = ?)
                    """,
                    (user_id,),
                ).fetchone()[0]
            else:
                alert_rules_count = conn.execute("SELECT COUNT(*) FROM alert_rules").fetchone()[0]
                unack_alerts = conn.execute(
                    "SELECT COUNT(*) FROM alert_events WHERE acknowledged = 0"
                ).fetchone()[0]
            cluster_rows = conn.execute(
                "SELECT categories_json, primary_attack_vector FROM clusters"
            ).fetchall()

        by_category: dict[str, int] = {}
        by_vector: dict[str, int] = {}
        for row in cluster_rows:
            for cat in json.loads(row["categories_json"] or "[]"):
                by_category[cat] = by_category.get(cat, 0) + 1
            vec = row["primary_attack_vector"]
            by_vector[vec] = by_vector.get(vec, 0) + 1

        return StatsOut(
            total_sources=total_sources,
            enabled_sources=enabled_sources,
            total_articles=total_articles,
            total_clusters=total_clusters,
            total_cves=total_cves,
            kev_clusters=kev_clusters,
            critical_clusters=critical_clusters,
            high_clusters=high_clusters,
            alert_rules_count=alert_rules_count,
            unacknowledged_alerts=unack_alerts,
            active_iocs_count=active_iocs_count,
            expired_iocs_count=expired_iocs_count,
            ransomware_victims_count=ransomware_victims_count,
            open_exposures_count=open_exposures_count,
            by_category=dict(sorted(by_category.items(), key=lambda kv: (-kv[1], kv[0]))),
            by_attack_vector=dict(sorted(by_vector.items(), key=lambda kv: (-kv[1], kv[0]))),
            last_ingest_at=self.get_meta("last_ingest_at"),
        )

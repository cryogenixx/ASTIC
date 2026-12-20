from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from .config import settings
from .default_feeds import DEFAULT_FEEDS
from .models import (
    AlertEventOut,
    AlertRuleCreate,
    AlertRuleOut,
    AlertRuleUpdate,
    ArticleOut,
    ClusterOut,
    CveEnrichment,
    SessionOut,
    SourceCreate,
    SourceOut,
    SourceUpdate,
    StatsOut,
    UserOut,
)


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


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
    description TEXT,
    poc_references_json TEXT NOT NULL DEFAULT '[]',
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
"""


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

            count = conn.execute("SELECT COUNT(*) FROM sources").fetchone()[0]
            seeded = conn.execute(
                "SELECT value FROM metadata WHERE key = 'defaults_seeded'"
            ).fetchone()
            if count == 0 and not seeded:
                now = utc_now_iso()
                for feed in DEFAULT_FEEDS:
                    conn.execute(
                        """
                        INSERT OR IGNORE INTO sources
                        (name, url, category, feed_type, enabled, trust_weight, poll_interval_minutes, tags_json, created_at)
                        VALUES (?, ?, ?, ?, 1, ?, ?, ?, ?)
                        """,
                        (
                            feed["name"],
                            feed["url"],
                            feed["category"],
                            feed["feed_type"],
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

    # ---- Metadata ----

    def set_meta(self, key: str, value: str) -> None:
        with self.connect() as conn:
            conn.execute("INSERT OR REPLACE INTO metadata (key, value) VALUES (?, ?)", (key, value))

    def get_meta(self, key: str) -> str | None:
        with self.connect() as conn:
            row = conn.execute("SELECT value FROM metadata WHERE key = ?", (key,)).fetchone()
            return row["value"] if row else None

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
            created_at=row["created_at"],
        )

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
            return [self._row_to_source(r) for r in rows]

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
            return self._row_to_source(row) if row else None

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

    def create_source(self, payload: SourceCreate) -> SourceOut:
        now = utc_now_iso()
        with self.connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO sources
                (name, url, category, feed_type, enabled, trust_weight, poll_interval_minutes, tags_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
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
        }
        set_clauses: list[str] = []
        params: list[Any] = []
        for field, val in updates.items():
            col = col_map[field]
            if field == "enabled":
                val = 1 if val else 0
            elif field == "tags":
                val = json.dumps(val or [])
            elif isinstance(val, str):
                val = val.strip()
            set_clauses.append(f"{col} = ?")
            params.append(val)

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
    ) -> None:
        with self.connect() as conn:
            conn.execute(
                """
                UPDATE sources
                SET last_fetched_at = ?, last_status = ?, last_error = ?
                WHERE id = ?
                """,
                (utc_now_iso(), status, error, source_id),
            )

    def reset_default_sources(self) -> int:
        now = utc_now_iso()
        added = 0
        with self.connect() as conn:
            for feed in DEFAULT_FEEDS:
                cur = conn.execute(
                    """
                    INSERT OR IGNORE INTO sources
                    (name, url, category, feed_type, enabled, trust_weight, poll_interval_minutes, tags_json, created_at)
                    VALUES (?, ?, ?, ?, 1, ?, ?, ?, ?)
                    """,
                    (
                        feed["name"],
                        feed["url"],
                        feed["category"],
                        feed["feed_type"],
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
        """Insert an article if new; returns (article_id, is_new)."""
        with self.connect() as conn:
            existing = conn.execute(
                "SELECT id FROM articles WHERE source_id = ? AND external_id = ?",
                (article["source_id"], article["external_id"]),
            ).fetchone()
            if existing:
                conn.execute(
                    """
                    UPDATE articles
                    SET title = ?, url = ?, summary = ?, published_at = ?,
                        cves_json = ?, mitre_techniques_json = ?, attack_vectors_json = ?,
                        threat_actors_json = ?, vendors_json = ?, exploit_signals_json = ?
                    WHERE id = ?
                    """,
                    (
                        article["title"],
                        article["url"],
                        article["summary"],
                        article["published_at"],
                        json.dumps(article["cves"]),
                        json.dumps(article["mitre_techniques"]),
                        json.dumps(article["attack_vectors"]),
                        json.dumps(article["threat_actors"]),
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
                 threat_actors_json, vendors_json, exploit_signals_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                    json.dumps(article["vendors"]),
                    json.dumps(article["exploit_signals"]),
                ),
            )
            return int(cur.lastrowid), True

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
                 description, poc_references_json, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                    description = COALESCE(excluded.description, cves.description),
                    poc_references_json = CASE WHEN excluded.poc_references_json != '[]' THEN excluded.poc_references_json ELSE cves.poc_references_json END,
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
                    cve.description,
                    json.dumps(cve.poc_references),
                    cve.updated_at or utc_now_iso(),
                ),
            )

    def _row_to_cve(self, row: sqlite3.Row) -> CveEnrichment:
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
            description=row["description"],
            poc_references=json.loads(row["poc_references_json"] or "[]"),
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

    def list_cves(self, *, kev_only: bool = False, limit: int = 100) -> list[CveEnrichment]:
        where = "WHERE in_kev = 1" if kev_only else ""
        with self.connect() as conn:
            rows = conn.execute(
                f"""
                SELECT * FROM cves
                {where}
                ORDER BY in_kev DESC, epss_score DESC NULLS LAST, cvss_score DESC NULLS LAST
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
            return [self._row_to_cve(r) for r in rows]

    # ---- Clusters ----

    def replace_clusters(self, cluster_records: list[dict[str, Any]]) -> int:
        """Rebuild cluster assignments atomically."""
        with self.connect() as conn:
            conn.execute("UPDATE articles SET cluster_id = NULL")
            conn.execute("DELETE FROM clusters")
            for rec in cluster_records:
                cur = conn.execute(
                    """
                    INSERT INTO clusters
                    (cluster_key, title, summary, primary_attack_vector, attack_vectors_json,
                     categories_json, cves_json, mitre_techniques_json, threat_actors_json,
                     vendors_json, max_cvss, max_epss, has_kev, exploit_maturity,
                     priority_score, severity_tier, article_count, source_count,
                     clustering_method, first_seen, last_seen)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                article_ids = rec["article_ids"]
                if article_ids:
                    placeholders = ",".join("?" for _ in article_ids)
                    conn.execute(
                        f"UPDATE articles SET cluster_id = ? WHERE id IN ({placeholders})",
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

        result: list[ClusterOut] = []
        for r in rows:
            cve_list = json.loads(r["cves_json"] or "[]")
            cve_details = [cves_map[c] for c in cve_list if c in cves_map]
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
                    mitre_techniques=json.loads(r["mitre_techniques_json"] or "[]"),
                    threat_actors=json.loads(r["threat_actors_json"] or "[]"),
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
                    articles=articles_by_cluster.get(r["id"], []),
                )
            )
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

    def get_stats(self, *, user_id: int | None = None) -> StatsOut:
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
            by_category=dict(sorted(by_category.items(), key=lambda kv: (-kv[1], kv[0]))),
            by_attack_vector=dict(sorted(by_vector.items(), key=lambda kv: (-kv[1], kv[0]))),
            last_ingest_at=self.get_meta("last_ingest_at"),
        )

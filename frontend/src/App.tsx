import { FormEvent, useCallback, useEffect, useState } from "react";
import { api } from "./api";
import {
  CATEGORY_LABELS,
  MATURITY_LABELS,
  type BriefingResponse,
  type Cluster,
  type FeedType,
  type Source,
  type SourceCategory,
  type SourcePayload,
  type Stats,
} from "./types";

function formatShortDate(iso?: string | null): string {
  if (!iso) return "—";
  const ms = Date.parse(iso);
  if (Number.isNaN(ms)) return iso.slice(0, 10);
  try {
    return new Date(ms).toLocaleDateString(undefined, { month: "short", day: "numeric", year: "numeric" });
  } catch {
    return iso.slice(0, 10);
  }
}

function formatUtcTimestamp(iso?: string | null): string {
  if (!iso) return "";
  const ms = Date.parse(iso);
  if (Number.isNaN(ms)) return iso;
  return new Date(ms).toISOString().replace("T", " ").slice(0, 16) + " UTC";
}

function relativeTime(iso?: string | null): string {
  if (!iso) return "—";
  const diffSec = Math.max(0, Math.floor((Date.now() - new Date(iso).getTime()) / 1000));
  if (diffSec < 60) return "just now";
  if (diffSec < 3600) return `${Math.floor(diffSec / 60)}m ago`;
  if (diffSec < 86400) return `${Math.floor(diffSec / 3600)}h ago`;
  const days = Math.floor(diffSec / 86400);
  return days < 30 ? `${days}d ago` : formatShortDate(iso);
}

const EMPTY_SOURCE_FORM: SourcePayload = {
  name: "",
  url: "",
  category: "news",
  feed_type: "rss",
  enabled: true,
  trust_weight: 1.1,
  poll_interval_minutes: 60,
  tags: [],
};

export default function App() {
  const [stats, setStats] = useState<Stats | null>(null);
  const [clusters, setClusters] = useState<Cluster[]>([]);
  const [sources, setSources] = useState<Source[]>([]);
  const [selectedCluster, setSelectedCluster] = useState<Cluster | null>(null);

  // Filters
  const [search, setSearch] = useState("");
  const [category, setCategory] = useState<string>("");
  const [attackVector, setAttackVector] = useState<string>("");
  const [kevOnly, setKevOnly] = useState(false);
  const [minCvss, setMinCvss] = useState("");
  const [minEpss, setMinEpss] = useState("");
  const [maturity, setMaturity] = useState("");
  const [sort, setSort] = useState("priority");

  // UI state
  const [theme, setTheme] = useState<"dark" | "light">(() => {
    try {
      const saved = localStorage.getItem("astic_theme");
      return saved === "light" || saved === "dark" ? saved : "dark";
    } catch {
      return "dark";
    }
  });
  const [banner, setBanner] = useState<{ text: string; isError?: boolean } | null>(null);
  const [syncing, setSyncing] = useState(false);
  const [showSources, setShowSources] = useState(false);
  const [showBriefing, setShowBriefing] = useState(false);

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", theme);
    try {
      localStorage.setItem("astic_theme", theme);
    } catch {
      // ignore storage errors
    }
  }, [theme]);

  // Source CRUD form state
  const [editingId, setEditingId] = useState<number | null>(null);
  const [srcForm, setSrcForm] = useState<SourcePayload>(EMPTY_SOURCE_FORM);
  const [tagsText, setTagsText] = useState("");
  const [srcFilter, setSrcFilter] = useState("");
  const [testMsg, setTestMsg] = useState<{ text: string; ok?: boolean } | null>(null);

  // Digest modal state
  const [digestCadence, setDigestCadence] = useState<"daily" | "trend_3d" | "weekly">("trend_3d");
  const [briefMinScore, setBriefMinScore] = useState(0);
  const [briefView, setBriefView] = useState<"email_preview" | "markdown" | "html" | "json">("markdown");
  const [briefKevOnly, setBriefKevOnly] = useState(false);
  const [briefing, setBriefing] = useState<BriefingResponse | null>(null);

  const notify = useCallback((text: string, isError = false) => {
    setBanner({ text, isError });
  }, []);

  const refreshClusters = useCallback(async () => {
    const data = await api.getClusters({
      search: search.trim(),
      category,
      attack_vector: attackVector,
      kev_only: kevOnly ? "true" : "",
      min_cvss: minCvss,
      min_epss: minEpss,
      exploit_maturity: maturity,
      sort,
    });
    setClusters(data);
  }, [search, category, attackVector, kevOnly, minCvss, minEpss, maturity, sort]);

  const refreshAll = useCallback(async () => {
    const [s, srcs] = await Promise.all([api.getStats(), api.getSources()]);
    setStats(s);
    setSources(srcs);
    await refreshClusters();
  }, [refreshClusters]);

  useEffect(() => {
    refreshAll().catch((e: Error) => notify(e.message, true));
  }, [refreshAll, notify]);

  const handleIngest = async () => {
    setSyncing(true);
    try {
      const res = await api.ingest();
      await refreshAll();
      notify(
        `Sync finished in ${res.duration_seconds}s: ${res.sources_succeeded}/${res.sources_processed} feeds ok, ${res.new_articles} new items, ${res.cves_enriched} CVEs enriched, ${res.clusters_built} clusters.`
      );
    } catch (e) {
      notify((e as Error).message, true);
    } finally {
      setSyncing(false);
    }
  };

  const handleSeedDemo = async () => {
    try {
      const res = await api.seedDemo();
      await refreshAll();
      notify(`Loaded sample CTI dataset (${res.articles_seeded} new items, ${res.clusters_built} clusters).`);
    } catch (e) {
      notify((e as Error).message, true);
    }
  };

  const handleSourceSubmit = async (e: FormEvent) => {
    e.preventDefault();
    const payload: SourcePayload = {
      ...srcForm,
      tags: tagsText
        .split(",")
        .map((t) => t.trim())
        .filter(Boolean),
    };
    try {
      if (editingId) {
        await api.updateSource(editingId, payload);
        notify(`Updated source "${payload.name}".`);
      } else {
        await api.createSource(payload);
        notify(`Added source "${payload.name}".`);
      }
      setEditingId(null);
      setSrcForm(EMPTY_SOURCE_FORM);
      setTagsText("");
      setTestMsg(null);
      await refreshAll();
    } catch (err) {
      notify((err as Error).message, true);
    }
  };

  const handleTestFeed = async () => {
    if (!srcForm.url.trim()) {
      setTestMsg({ text: "Enter a feed URL first.", ok: false });
      return;
    }
    setTestMsg({ text: "Testing feed..." });
    try {
      const res = await api.testFeed(srcForm.url.trim(), srcForm.feed_type);
      if (res.ok) {
        setTestMsg({ text: `OK: ${res.title ?? "Feed"} (${res.entry_count} entries)`, ok: true });
        if (!srcForm.name.trim() && res.title) {
          setSrcForm((prev) => ({ ...prev, name: res.title ?? prev.name }));
        }
      } else {
        setTestMsg({ text: `Failed: ${res.error}`, ok: false });
      }
    } catch (err) {
      setTestMsg({ text: `Failed: ${(err as Error).message}`, ok: false });
    }
  };

  const handleGenerateBriefing = useCallback(
    async (cadence = digestCadence, view = briefView, minScore = briefMinScore, kev = briefKevOnly) => {
      const apiFormat = view === "email_preview" ? "html" : view;
      const res = await api.getDigest(cadence, {
        format: apiFormat,
        min_score: minScore,
        kev_only: kev,
        limit: 20,
      });
      setBriefing(res);
    },
    [digestCadence, briefView, briefMinScore, briefKevOnly]
  );

  useEffect(() => {
    if (showBriefing) {
      handleGenerateBriefing().catch((e: Error) => notify(e.message, true));
    }
  }, [showBriefing, handleGenerateBriefing, notify]);

  const filteredSources = sources.filter((s) => {
    const q = srcFilter.trim().toLowerCase();
    if (!q) return true;
    return (
      s.name.toLowerCase().includes(q) ||
      s.url.toLowerCase().includes(q) ||
      s.category.toLowerCase().includes(q)
    );
  });

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="topbar-brand">
          <img className="brand-logo" src="/astic-logo.png" alt="ASTIC logo" />
          <div>
            <h1 className="brand-title">ASTIC</h1>
            <p className="brand-subtitle">CTI &amp; Vulnerability RSS Intelligence</p>
          </div>
        </div>

        <div className="telemetry-strip">
          <div className="metric-chip">
            <span className="metric-label">Clusters</span>
            <span className="metric-value">{stats?.total_clusters ?? 0}</span>
          </div>
          <div className="metric-chip metric-critical">
            <span className="metric-label">Critical</span>
            <span className="metric-value">{stats?.critical_clusters ?? 0}</span>
          </div>
          <div className="metric-chip metric-kev">
            <span className="metric-label">CISA KEV</span>
            <span className="metric-value">{stats?.kev_clusters ?? 0}</span>
          </div>
          <div className="metric-chip">
            <span className="metric-label">Active Feeds</span>
            <span className="metric-value">
              {stats ? `${stats.enabled_sources}/${stats.total_sources}` : "0/0"}
            </span>
          </div>
        </div>

        <div className="topbar-actions">
          <button className="btn btn-primary" disabled={syncing} onClick={handleIngest}>
            {syncing ? "Syncing..." : "Refresh Feeds"}
          </button>
          <button
            className="btn btn-secondary"
            onClick={() => setShowBriefing(true)}
          >
            Digests &amp; Trends
          </button>
          <button className="btn btn-secondary" onClick={() => setShowSources(true)}>
            Manage Sources
          </button>
          <button
            className="theme-toggle-btn"
            type="button"
            aria-label={theme === "dark" ? "Switch to Light Mode" : "Switch to Dark Mode"}
            title={theme === "dark" ? "Switch to Light Mode" : "Switch to Dark Mode"}
            aria-pressed={theme === "dark"}
            onClick={() => setTheme((prev) => (prev === "dark" ? "light" : "dark"))}
          >
            <svg className="theme-icon-sun" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
              <circle cx="12" cy="12" r="4" />
              <path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41" />
            </svg>
            <svg className="theme-icon-moon" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
              <path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z" />
            </svg>
          </button>
        </div>
      </header>

      {banner && (
        <div className={`status-banner ${banner.isError ? "error" : ""}`} role="status">
          {banner.text}
        </div>
      )}

      <div className="workspace">
        <aside className="sidebar">
          <section className="filter-section">
            <h2 className="section-heading">Intelligence Streams</h2>
            <ul className="nav-list">
              <li>
                <button
                  className={`nav-item-btn ${category === "" ? "active" : ""}`}
                  onClick={() => setCategory("")}
                >
                  <span>All Streams</span>
                  <span className="nav-count">{stats?.total_clusters ?? 0}</span>
                </button>
              </li>
              {(Object.entries(CATEGORY_LABELS) as [SourceCategory, string][]).map(([key, label]) => (
                <li key={key}>
                  <button
                    className={`nav-item-btn ${category === key ? "active" : ""}`}
                    onClick={() => setCategory(key)}
                  >
                    <span>{label}</span>
                    <span className="nav-count">{stats?.by_category[key] ?? 0}</span>
                  </button>
                </li>
              ))}
            </ul>
          </section>

          <section className="filter-section">
            <h2 className="section-heading">Risk &amp; Exploit Scoring</h2>
            <label className="toggle-row">
              <span>CISA KEV Only</span>
              <input type="checkbox" checked={kevOnly} onChange={(e) => setKevOnly(e.target.checked)} />
            </label>

            <div className="field-group">
              <label>Min CVSS Score</label>
              <select value={minCvss} onChange={(e) => setMinCvss(e.target.value)}>
                <option value="">Any CVSS</option>
                <option value="9.0">9.0+ (Critical)</option>
                <option value="7.0">7.0+ (High+)</option>
                <option value="4.0">4.0+ (Medium+)</option>
              </select>
            </div>

            <div className="field-group">
              <label>Min EPSS Probability</label>
              <select value={minEpss} onChange={(e) => setMinEpss(e.target.value)}>
                <option value="">Any EPSS</option>
                <option value="0.70">70%+ (Imminent)</option>
                <option value="0.25">25%+ (Elevated)</option>
                <option value="0.10">10%+ (Notable)</option>
              </select>
            </div>

            <div className="field-group">
              <label>Exploit Maturity</label>
              <select value={maturity} onChange={(e) => setMaturity(e.target.value)}>
                <option value="">Any Maturity</option>
                <option value="weaponized_kev">Weaponized (CISA KEV)</option>
                <option value="active_exploitation">Active Exploitation</option>
                <option value="poc_available">PoC Observed</option>
                <option value="unproven">Unproven</option>
              </select>
            </div>

            <button
              className="btn btn-ghost btn-full"
              onClick={() => {
                setSearch("");
                setCategory("");
                setAttackVector("");
                setKevOnly(false);
                setMinCvss("");
                setMinEpss("");
                setMaturity("");
                setSort("priority");
              }}
            >
              Reset Filters
            </button>
          </section>

          <section className="filter-section">
            <h2 className="section-heading">Attack Vectors</h2>
            <ul className="nav-list">
              {Object.entries(stats?.by_attack_vector ?? {}).map(([vec, count]) => (
                <li key={vec}>
                  <button
                    className={`nav-item-btn ${attackVector === vec ? "active" : ""}`}
                    onClick={() => setAttackVector(attackVector === vec ? "" : vec)}
                  >
                    <span>{vec}</span>
                    <span className="nav-count">{count}</span>
                  </button>
                </li>
              ))}
            </ul>
          </section>
        </aside>

        <main className="main-panel">
          <div className="toolbar">
            <div className="search-box">
              <input
                type="search"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search CVEs, vendors, threat actors, attack vectors, TTPs..."
              />
            </div>
            <div className="toolbar-controls">
              <label className="inline-label">Sort</label>
              <select value={sort} onChange={(e) => setSort(e.target.value)}>
                <option value="priority">Priority Score</option>
                <option value="recent">Most Recent (Updated)</option>
                <option value="newest">First Published (Newest)</option>
                <option value="cvss">Highest CVSS</option>
                <option value="epss">Highest EPSS</option>
                <option value="sources">Most Corroborated</option>
              </select>
              <button className="btn btn-ghost" onClick={handleSeedDemo}>
                Load Sample Intel
              </button>
            </div>
          </div>

          <div className="stream-header">
            <span className="muted-text">{clusters.length} correlated threat clusters</span>
            <span className="muted-text">
              {stats?.last_ingest_at ? `Last sync: ${relativeTime(stats.last_ingest_at)}` : "Not synced yet"}
            </span>
          </div>

          <div className="cluster-list">
            {clusters.length === 0 ? (
              <div className="empty-state">
                <h3>No Threat Clusters to Display</h3>
                <p>Refresh your feeds or load sample CTI data to explore clustering and CVSS/EPSS/KEV scoring.</p>
                <div className="empty-actions">
                  <button className="btn btn-primary" onClick={handleSeedDemo}>
                    Load Sample Intel
                  </button>
                  <button className="btn btn-secondary" onClick={handleIngest}>
                    Refresh Live Feeds
                  </button>
                </div>
              </div>
            ) : (
              clusters.map((c) => (
                <article
                  key={c.id}
                  className={`cluster-card tier-${c.severity_tier}`}
                  onClick={() => api.getCluster(c.id).then(setSelectedCluster)}
                >
                  <div className="score-col">
                    <div className="score-number">{Math.round(c.priority_score)}</div>
                    <span className="tier-label">{c.severity_tier}</span>
                  </div>

                  <div className="cluster-body">
                    <div className="cluster-kicker">
                      <span className="vector-tag">{c.primary_attack_vector}</span>
                      {c.has_kev && <span className="kev-pill">CISA KEV</span>}
                      <span className="muted-text">
                        {c.categories.map((cat) => CATEGORY_LABELS[cat] ?? cat).join(" · ")}
                      </span>
                    </div>
                    <h3 className="cluster-title">{c.title}</h3>
                    <p className="cluster-summary">{c.summary}</p>
                    <div className="entity-row">
                      {c.cves.slice(0, 4).map((id) => (
                        <span key={id} className="pill pill-cve">{id}</span>
                      ))}
                      {c.mitre_techniques.slice(0, 3).map((t) => (
                        <span key={t} className="pill pill-mitre">{t}</span>
                      ))}
                      {c.threat_actors.slice(0, 2).map((a) => (
                        <span key={a} className="pill pill-actor">{a}</span>
                      ))}
                      {c.vendors.slice(0, 3).map((v) => (
                        <span key={v} className="pill">{v}</span>
                      ))}
                    </div>
                    <div className="cluster-meta-line">
                      <span>{c.source_count} source(s) ({c.article_count} item(s))</span>
                      <span>•</span>
                      <span title={`First published / seen: ${formatUtcTimestamp(c.first_seen)}`}>
                        First seen {formatShortDate(c.first_seen)}
                      </span>
                      <span>•</span>
                      <span title={`Last updated: ${formatUtcTimestamp(c.last_seen)}`}>
                        Updated {relativeTime(c.last_seen)}
                      </span>
                      <span>•</span>
                      <span className="mono-meta">{c.clustering_method}</span>
                    </div>
                  </div>

                  <div className="telemetry-col">
                    <div className="telemetry-grid">
                      <div className="t-metric">
                        <span className="t-metric-label">Max CVSS</span>
                        <span className="t-metric-val">
                          {c.max_cvss != null ? c.max_cvss.toFixed(1) : "—"}
                        </span>
                      </div>
                      <div className="t-metric">
                        <span className="t-metric-label">Max EPSS</span>
                        <span className="t-metric-val">
                          {c.max_epss != null ? `${(c.max_epss * 100).toFixed(1)}%` : "—"}
                        </span>
                      </div>
                    </div>
                    <div className="maturity-box">
                      <span className="t-metric-label">Exploit Maturity</span>
                      <span className={`maturity-val mat-${c.exploit_maturity}`}>
                        {MATURITY_LABELS[c.exploit_maturity]}
                      </span>
                    </div>
                    <div className="source-badge-line">
                      <span>Inspect {c.article_count} linked story(s)</span>
                      <span>&rarr;</span>
                    </div>
                  </div>
                </article>
              ))
            )}
          </div>
        </main>
      </div>

      {/* Cluster Detail Drawer */}
      {selectedCluster && (
        <>
          <div className="backdrop" onClick={() => setSelectedCluster(null)} />
          <aside className="drawer">
            <div className="drawer-header">
              <div>
                <span className={`tier-badge ${selectedCluster.severity_tier}`}>
                  {selectedCluster.severity_tier.toUpperCase()} • {Math.round(selectedCluster.priority_score)}/100
                </span>
                <span className="mono-meta">Clustered via {selectedCluster.clustering_method}</span>
              </div>
              <button className="icon-btn" onClick={() => setSelectedCluster(null)}>&times;</button>
            </div>
            <div className="drawer-body">
              <div>
                <h2 className="drawer-title">{selectedCluster.title}</h2>
                <div className="cluster-meta-line" style={{ margin: "6px 0 10px" }}>
                  <span title={formatUtcTimestamp(selectedCluster.first_seen)}>
                    First published: <strong>{formatShortDate(selectedCluster.first_seen)}</strong>
                  </span>
                  <span>•</span>
                  <span title={formatUtcTimestamp(selectedCluster.last_seen)}>
                    Last updated: <strong>{formatShortDate(selectedCluster.last_seen)}</strong> ({relativeTime(selectedCluster.last_seen)})
                  </span>
                </div>
                <p className="muted-text" style={{ color: "var(--text-secondary)" }}>
                  {selectedCluster.summary}
                </p>
              </div>
              {selectedCluster.cve_details.length > 0 && (
                <section>
                  <h3 className="drawer-section-title">Vulnerability Telemetry</h3>
                  <table className="cve-detail-table">
                    <thead>
                      <tr>
                        <th>CVE</th>
                        <th>CVSS</th>
                        <th>EPSS</th>
                        <th>Maturity / KEV</th>
                      </tr>
                    </thead>
                    <tbody>
                      {selectedCluster.cve_details.map((d) => (
                        <tr key={d.cve_id}>
                          <td className="pill-cve">{d.cve_id}</td>
                          <td className="mono-meta" style={{ color: "var(--text-primary)" }}>
                            {d.cvss_score != null ? `${d.cvss_score.toFixed(1)} (${d.cvss_severity ?? ""})` : "—"}
                          </td>
                          <td className="mono-meta" style={{ color: "var(--text-primary)" }}>
                            {d.epss_score != null ? `${(d.epss_score * 100).toFixed(1)}%` : "—"}
                          </td>
                          <td>
                            {d.in_kev ? (
                              <span className="kev-pill">CISA KEV</span>
                            ) : (
                              <span className={`mat-${d.exploit_maturity}`}>
                                {MATURITY_LABELS[d.exploit_maturity]}
                              </span>
                            )}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </section>
              )}
              <section>
                <h3 className="drawer-section-title">
                  Corroborated Source Coverage ({selectedCluster.articles.length})
                </h3>
                <div className="article-list">
                  {selectedCluster.articles.map((a) => (
                    <div key={a.id} className="article-item">
                      <div className="article-item-head">
                        <span className="article-source">{a.source_name}</span>
                        <span>{relativeTime(a.published_at)}</span>
                      </div>
                      <a
                        className="article-item-title"
                        href={a.url}
                        target="_blank"
                        rel="noopener noreferrer"
                      >
                        {a.title}
                      </a>
                      <p className="article-item-summary">{a.summary}</p>
                    </div>
                  ))}
                </div>
              </section>
            </div>
          </aside>
        </>
      )}

      {/* Sources CRUD Modal */}
      {showSources && (
        <div className="modal-overlay" role="dialog" aria-modal="true">
          <div className="modal">
            <div className="modal-header">
              <div>
                <h2>Manage Intelligence Sources</h2>
                <p className="muted-text">Add, edit, test, toggle, or remove RSS/Atom/JSON feeds.</p>
              </div>
              <button className="icon-btn" onClick={() => setShowSources(false)}>&times;</button>
            </div>
            <div className="modal-body sources-layout">
              <form className="source-form" onSubmit={handleSourceSubmit}>
                <h3>{editingId ? `Edit Source #${editingId}` : "Add New Source"}</h3>
                <div className="field-group">
                  <label>Source Name</label>
                  <input
                    type="text"
                    required
                    value={srcForm.name}
                    onChange={(e) => setSrcForm({ ...srcForm, name: e.target.value })}
                  />
                </div>
                <div className="field-group">
                  <label>Feed URL</label>
                  <div className="input-with-btn">
                    <input
                      type="url"
                      required
                      value={srcForm.url}
                      onChange={(e) => setSrcForm({ ...srcForm, url: e.target.value })}
                    />
                    <button type="button" className="btn btn-secondary" onClick={handleTestFeed}>
                      Test
                    </button>
                  </div>
                  {testMsg && (
                    <div className={`helper-text ${testMsg.ok === true ? "ok" : testMsg.ok === false ? "err" : ""}`}>
                      {testMsg.text}
                    </div>
                  )}
                </div>
                <div className="form-row-2">
                  <div className="field-group">
                    <label>Category</label>
                    <select
                      value={srcForm.category}
                      onChange={(e) => setSrcForm({ ...srcForm, category: e.target.value as SourceCategory })}
                    >
                      {(Object.entries(CATEGORY_LABELS) as [SourceCategory, string][]).map(([k, v]) => (
                        <option key={k} value={k}>{v}</option>
                      ))}
                    </select>
                  </div>
                  <div className="field-group">
                    <label>Feed Format</label>
                    <select
                      value={srcForm.feed_type}
                      onChange={(e) => setSrcForm({ ...srcForm, feed_type: e.target.value as FeedType })}
                    >
                      <option value="rss">RSS / Atom / RDF</option>
                      <option value="cisa_kev_json">CISA KEV JSON</option>
                    </select>
                  </div>
                </div>
                <div className="form-row-2">
                  <div className="field-group">
                    <label>Trust Weight</label>
                    <input
                      type="number"
                      step="0.05"
                      min="0.2"
                      max="2.0"
                      value={srcForm.trust_weight}
                      onChange={(e) => setSrcForm({ ...srcForm, trust_weight: parseFloat(e.target.value) || 1.0 })}
                    />
                  </div>
                  <div className="field-group">
                    <label>Poll Interval (min)</label>
                    <input
                      type="number"
                      min="5"
                      max="1440"
                      value={srcForm.poll_interval_minutes}
                      onChange={(e) =>
                        setSrcForm({ ...srcForm, poll_interval_minutes: parseInt(e.target.value, 10) || 60 })
                      }
                    />
                  </div>
                </div>
                <div className="field-group">
                  <label>Tags</label>
                  <input type="text" value={tagsText} onChange={(e) => setTagsText(e.target.value)} />
                </div>
                <label className="toggle-row">
                  <span>Source Enabled</span>
                  <input
                    type="checkbox"
                    checked={srcForm.enabled}
                    onChange={(e) => setSrcForm({ ...srcForm, enabled: e.target.checked })}
                  />
                </label>
                <div className="form-actions">
                  <button className="btn btn-primary" type="submit">
                    {editingId ? "Save Changes" : "Add Source"}
                  </button>
                  {editingId && (
                    <button
                      type="button"
                      className="btn btn-ghost"
                      onClick={() => {
                        setEditingId(null);
                        setSrcForm(EMPTY_SOURCE_FORM);
                        setTagsText("");
                      }}
                    >
                      Cancel
                    </button>
                  )}
                </div>
              </form>

              <div className="sources-list-pane">
                <div className="sources-list-header">
                  <input
                    type="search"
                    value={srcFilter}
                    onChange={(e) => setSrcFilter(e.target.value)}
                    placeholder="Filter sources..."
                  />
                  <button
                    className="btn btn-ghost"
                    onClick={async () => {
                      const res = await api.resetDefaultSources();
                      await refreshAll();
                      notify(`Restored ${res.added} default sources.`);
                    }}
                  >
                    Restore Defaults
                  </button>
                </div>
                <div className="sources-table-wrap">
                  <table className="sources-table">
                    <thead>
                      <tr>
                        <th>Source</th>
                        <th>Category</th>
                        <th>Weight</th>
                        <th>Items</th>
                        <th style={{ textAlign: "right" }}>Actions</th>
                      </tr>
                    </thead>
                    <tbody>
                      {filteredSources.map((s) => (
                        <tr key={s.id} style={{ opacity: s.enabled ? 1 : 0.52 }}>
                          <td>
                            <strong>{s.name}</strong>
                            {/^https?:\/\//i.test(s.url) ? (
                              <a
                                className="source-url-cell source-url-link"
                                href={s.url}
                                target="_blank"
                                rel="noopener noreferrer"
                                title={`Open feed: ${s.url}`}
                              >
                                {s.url}
                              </a>
                            ) : (
                              <div className="source-url-cell">{s.url}</div>
                            )}
                          </td>
                          <td>{CATEGORY_LABELS[s.category] ?? s.category}</td>
                          <td className="mono-meta">{s.trust_weight.toFixed(2)}</td>
                          <td className="mono-meta">{s.article_count}</td>
                          <td>
                            <div className="row-actions">
                              <button
                                className="btn btn-ghost btn-sm"
                                onClick={async () => {
                                  await api.updateSource(s.id, { enabled: !s.enabled });
                                  await refreshAll();
                                }}
                              >
                                {s.enabled ? "Disable" : "Enable"}
                              </button>
                              <button
                                className="btn btn-secondary btn-sm"
                                onClick={() => {
                                  setEditingId(s.id);
                                  setSrcForm({
                                    name: s.name,
                                    url: s.url,
                                    category: s.category,
                                    feed_type: s.feed_type,
                                    enabled: s.enabled,
                                    trust_weight: s.trust_weight,
                                    poll_interval_minutes: s.poll_interval_minutes,
                                    tags: s.tags,
                                  });
                                  setTagsText(s.tags.join(", "));
                                }}
                              >
                                Edit
                              </button>
                              <button
                                className="btn btn-danger btn-sm"
                                onClick={async () => {
                                  await api.deleteSource(s.id);
                                  await refreshAll();
                                }}
                              >
                                Remove
                              </button>
                            </div>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Digests & Trends Modal */}
      {showBriefing && (
        <div className="modal-overlay" role="dialog" aria-modal="true">
          <div className="modal">
            <div className="modal-header">
              <div>
                <h2>Digests &amp; Threat Trends</h2>
                <p className="muted-text">
                  {briefing?.analytics?.subtitle ??
                    "Switch between Daily (24h), 3-Day Trend (72h), and Weekly (7d) reports."}
                </p>
              </div>
              <button className="icon-btn" onClick={() => setShowBriefing(false)}>&times;</button>
            </div>
            <div className="modal-body digest-modal-body">
              <div className="digest-tabs-bar">
                <div className="segmented-tabs" role="tablist">
                  {(
                    [
                      ["daily", "Daily", "24h"],
                      ["trend_3d", "3-Day Trend", "72h"],
                      ["weekly", "Weekly Digest", "7d"],
                    ] as const
                  ).map(([key, label, sub]) => (
                    <button
                      key={key}
                      type="button"
                      className={`seg-tab ${digestCadence === key ? "active" : ""}`}
                      onClick={() => setDigestCadence(key)}
                    >
                      {label} <span className="tab-sub">{sub}</span>
                    </button>
                  ))}
                </div>

                <div className="digest-filter-inline">
                  <div className="field-group field-inline">
                    <label>Min Score</label>
                    <input
                      type="number"
                      min={0}
                      max={100}
                      style={{ width: 74 }}
                      value={briefMinScore}
                      onChange={(e) => setBriefMinScore(Number(e.target.value))}
                    />
                  </div>
                  <label className="checkbox-inline">
                    <input
                      type="checkbox"
                      checked={briefKevOnly}
                      onChange={(e) => setBriefKevOnly(e.target.checked)}
                    />
                    <span>KEV Only</span>
                  </label>
                  <div className="field-group field-inline">
                    <label>View</label>
                    <select
                      style={{ width: 180 }}
                      value={briefView}
                      onChange={(e) =>
                        setBriefView(e.target.value as "email_preview" | "markdown" | "html" | "json")
                      }
                    >
                      <option value="email_preview">Email Preview (HTML)</option>
                      <option value="markdown">Markdown Brief</option>
                      <option value="html">HTML Source</option>
                      <option value="json">JSON Payload</option>
                    </select>
                  </div>
                  <button
                    className="btn btn-secondary btn-sm"
                    onClick={() =>
                      briefing &&
                      navigator.clipboard.writeText(
                        briefView === "email_preview" ? briefing.html_content : briefing.content
                      )
                    }
                  >
                    Copy
                  </button>
                </div>
              </div>

              {briefing?.analytics && (
                <div className="digest-analytics-panel">
                  <div className="digest-kpi-col">
                    <div className="digest-kpi-grid">
                      <div className="digest-kpi-card">
                        <span className="metric-label">Clusters</span>
                        <span className="digest-kpi-val">{briefing.analytics.current_clusters}</span>
                        <span className="digest-kpi-delta">
                          {briefing.analytics.cluster_delta >= 0 ? "+" : ""}
                          {briefing.analytics.cluster_delta} vs prior
                        </span>
                      </div>
                      <div className="digest-kpi-card">
                        <span className="metric-label">Critical</span>
                        <span className="digest-kpi-val" style={{ color: "var(--crit)" }}>
                          {briefing.analytics.current_critical}
                        </span>
                        <span className="digest-kpi-delta">
                          {briefing.analytics.critical_delta >= 0 ? "+" : ""}
                          {briefing.analytics.critical_delta} vs prior
                        </span>
                      </div>
                      <div className="digest-kpi-card">
                        <span className="metric-label">CISA KEV</span>
                        <span className="digest-kpi-val" style={{ color: "var(--high)" }}>
                          {briefing.analytics.current_kev}
                        </span>
                        <span className="digest-kpi-delta">
                          {briefing.analytics.kev_delta >= 0 ? "+" : ""}
                          {briefing.analytics.kev_delta} vs prior
                        </span>
                      </div>
                      <div className="digest-kpi-card">
                        <span className="metric-label">Articles</span>
                        <span className="digest-kpi-val">{briefing.analytics.current_articles}</span>
                        <span className="digest-kpi-delta">
                          {briefing.analytics.article_delta >= 0 ? "+" : ""}
                          {briefing.analytics.article_delta} vs prior
                        </span>
                      </div>
                    </div>
                    {briefing.analytics.highlights.length > 0 && (
                      <ul className="digest-highlights">
                        {briefing.analytics.highlights.slice(0, 4).map((h, i) => (
                          <li key={i}>{h}</li>
                        ))}
                      </ul>
                    )}
                  </div>

                  <div className="trend-panel">
                    <h3 className="trend-panel-title">
                      Attack Vector Momentum (vs prior {briefing.analytics.window_hours}h)
                    </h3>
                    {briefing.analytics.trending_vectors.slice(0, 5).map((v) => {
                      const maxV = Math.max(
                        1,
                        ...briefing.analytics!.trending_vectors.map((x) => x.current_count)
                      );
                      return (
                        <div key={v.name} className="trend-bar-row">
                          <span>{v.name}</span>
                          <div className="trend-bar-track">
                            <div
                              className="trend-bar-fill"
                              style={{ width: `${Math.round((v.current_count / maxV) * 100)}%` }}
                            />
                          </div>
                          <span className={`trend-pill ${v.direction}`}>
                            {v.current_count} · {v.direction.toUpperCase()} {v.delta >= 0 ? "+" : ""}
                            {v.delta}
                          </span>
                        </div>
                      );
                    })}
                  </div>
                </div>
              )}

              {briefView === "email_preview" ? (
                <iframe
                  className="briefing-iframe"
                  title="HTML Email Digest Preview"
                  sandbox="allow-popups allow-popups-to-escape-sandbox"
                  srcDoc={briefing?.html_content ?? ""}
                />
              ) : (
                <pre className="briefing-output">{briefing?.content ?? "Generating..."}</pre>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

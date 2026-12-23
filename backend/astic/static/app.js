const CATEGORY_LABELS = {
  cve_kev: "CVE & KEV Releases",
  vendor_advisory: "Vendor Advisories",
  adversary_campaign: "Adversary Campaigns",
  detection_content: "Detection Content",
  supply_chain: "Supply Chain & OSS",
  gov_bulletin: "Gov & CERT Bulletins",
  tradecraft: "Tradecraft & Research",
  news: "Cybersecurity News",
};

const MATURITY_LABELS = {
  weaponized_kev: "Weaponized (KEV)",
  active_exploitation: "Active Exploitation",
  poc_available: "PoC Observed",
  unproven: "Unproven",
  unknown: "Unknown",
};

const state = {
  authProviders: null,
  currentUser: null,
  currentSession: null,
  authMode: "login", // "login" | "register"
  mfaChallengeToken: null,
  mfaRecoveryCodes: [],
  sessions: [],
  users: [],
  oktaConfig: null,
  secTab: "mfa",
  clusters: [],
  sources: [],
  stats: null,
  alertRules: [],
  alertEvents: [],
  scheduler: null,
  selectedClusterId: null,
  alertsTab: "events",
  editingRuleId: null,
  clientProfiles: [],
  activeProfileId: "",
  editingProfileId: null,
  integrations: [],
  filters: {
    search: "",
    category: "",
    attack_vector: "",
    kev_only: false,
    relevant_only: false,
    min_cvss: "",
    min_epss: "",
    exploit_maturity: "",
    sort: "priority",
  },
  editingSourceId: null,
  lastBriefing: null,
  digestCadence: "trend_3d",
};

const $ = (id) => document.getElementById(id);

function escapeHtml(str) {
  if (str === null || str === undefined) return "";
  return String(str)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function parseTimestampMs(isoStr) {
  if (!isoStr) return 0;
  const ms = Date.parse(isoStr);
  return Number.isNaN(ms) ? 0 : ms;
}

function formatShortDate(isoStr) {
  if (!isoStr) return "—";
  const ms = parseTimestampMs(isoStr);
  if (!ms) return String(isoStr).slice(0, 10);
  try {
    return new Date(ms).toLocaleDateString(undefined, {
      month: "short",
      day: "numeric",
      year: "numeric",
    });
  } catch {
    return String(isoStr).slice(0, 10);
  }
}

function formatUtcTimestamp(isoStr) {
  if (!isoStr) return "";
  const ms = parseTimestampMs(isoStr);
  if (!ms) return String(isoStr);
  return new Date(ms).toISOString().replace("T", " ").slice(0, 16) + " UTC";
}

function relativeTime(isoStr) {
  if (!isoStr) return "—";
  const dt = new Date(isoStr);
  const diffSec = Math.max(0, Math.floor((Date.now() - dt.getTime()) / 1000));
  if (diffSec < 60) return "just now";
  if (diffSec < 3600) return `${Math.floor(diffSec / 60)}m ago`;
  if (diffSec < 86400) return `${Math.floor(diffSec / 3600)}h ago`;
  const days = Math.floor(diffSec / 86400);
  if (days < 30) return `${days}d ago`;
  return formatShortDate(isoStr);
}

function showBanner(message, isError = false) {
  const el = $("status-banner");
  el.textContent = message;
  el.classList.toggle("error", isError);
  el.classList.remove("hidden");
  clearTimeout(showBanner._timer);
  showBanner._timer = setTimeout(() => el.classList.add("hidden"), 6500);
}

const STATIC_SOURCES_KEY = "astic_pages_sources_v1";
const STATIC_RULES_KEY = "astic_pages_rules_v1";
const STATIC_ACKS_KEY = "astic_pages_acked_v1";
const STATIC_IOCS_KEY = "astic_pages_iocs_v1";
const STATIC_PROFILE_KEY = "astic_pages_profile_v1";
const STATIC_EXPOSURES_KEY = "astic_pages_exposures_v1";
const STATIC_CLIENT_PROFILES_KEY = "astic_client_profiles_v1";
const ACTIVE_PROFILE_KEY = "astic_active_profile_v1";
let staticCache = null;

function _termInText(term, haystackLower) {
  const low = String(term || "").trim().toLowerCase();
  if (!low) return false;
  if (low.length <= 3) {
    const escaped = low.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    return new RegExp(`(?<![a-z0-9])${escaped}(?![a-z0-9])`).test(haystackLower);
  }
  return haystackLower.includes(low);
}

function scoreClusterRelevanceJS(cluster, profile) {
  if (!profile) return null;
  const reasons = [];
  let score = 0;
  const clusterVendors = new Set((cluster.vendors || []).map((v) => String(v).toLowerCase()));
  const cveCpes = [];
  const cveProducts = [];
  for (const cd of cluster.cve_details || []) {
    cveCpes.push(...(cd.cpes || []));
    cveProducts.push(...(cd.affected_products || []));
  }
  const cpesBlob = cveCpes.join(" ").toLowerCase();
  const productsBlob = cveProducts.join(" ").toLowerCase();
  const textParts = [
    cluster.title || "",
    cluster.summary || "",
    cluster.primary_attack_vector || "",
    (cluster.vendors || []).join(" "),
    (cluster.cves || []).join(" "),
    (cluster.threat_actors || []).join(" "),
    productsBlob,
    cpesBlob,
  ];
  for (const art of (cluster.articles || []).slice(0, 12)) {
    textParts.push(art.title || "", (art.summary || "").slice(0, 400));
  }
  const fullText = textParts.join(" ").toLowerCase();

  const prodHits = [];
  for (const prod of profile.products || []) {
    const low = String(prod || "").trim().toLowerCase();
    if (!low) continue;
    const cpeTok = low.replace(/[^a-z0-9._-]+/g, "_");
    if (cpesBlob.includes(low) || cpesBlob.includes(cpeTok) || _termInText(prod, productsBlob)) {
      prodHits.push(`CPE/Product: ${prod}`);
    } else if (_termInText(prod, fullText)) {
      prodHits.push(`Product: ${prod}`);
    }
  }
  if (prodHits.length) {
    score += Math.min(45, 28 + (prodHits.length - 1) * 9);
    reasons.push(...prodHits.slice(0, 3));
  }

  const venHits = [];
  for (const ven of profile.vendors || []) {
    const low = String(ven || "").trim().toLowerCase();
    if (!low) continue;
    if (clusterVendors.has(low) || cpesBlob.includes(`:${low}:`) || _termInText(ven, fullText)) {
      venHits.push(`Stack: ${ven}`);
    }
  }
  if (venHits.length) {
    score += Math.min(35, 22 + (venHits.length - 1) * 7);
    reasons.push(...venHits.slice(0, 3));
  }

  const domHits = [];
  for (const dom of profile.domains || []) {
    const low = String(dom || "").trim().toLowerCase();
    if (low && fullText.includes(low)) domHits.push(`Domain: ${dom}`);
  }
  if (domHits.length) {
    score += Math.min(30, 25 + (domHits.length - 1) * 5);
    reasons.push(...domHits.slice(0, 2));
  }

  const actorSectors = (cluster.actor_profiles || []).flatMap((p) => p.target_sectors || []).join(" ").toLowerCase();
  const actorCountries = (cluster.actor_profiles || []).flatMap((p) => p.target_countries || []).join(" ").toLowerCase();

  const secHits = [];
  for (const sec of profile.sectors || []) {
    if (_termInText(sec, actorSectors) || _termInText(sec, fullText)) secHits.push(`Sector: ${sec}`);
  }
  if (secHits.length) {
    score += Math.min(20, 14 + (secHits.length - 1) * 6);
    reasons.push(...secHits.slice(0, 2));
  }

  const geoHits = [];
  for (const geo of profile.countries || []) {
    if (_termInText(geo, actorCountries) || _termInText(geo, fullText)) geoHits.push(`Region: ${geo}`);
  }
  if (geoHits.length) {
    score += Math.min(12, 10 + (geoHits.length - 1) * 2);
    reasons.push(...geoHits.slice(0, 2));
  }

  const kwHits = [];
  for (const kw of profile.keywords || []) {
    if (_termInText(kw, fullText)) kwHits.push(`Keyword: ${kw}`);
  }
  if (kwHits.length) {
    score += Math.min(20, 12 + (kwHits.length - 1) * 4);
    reasons.push(...kwHits.slice(0, 2));
  }

  if (score > 0) {
    if (cluster.has_kev || (cluster.cve_details || []).some((d) => d.in_vulncheck_kev)) score += 10;
    else if (cluster.exploit_maturity === "active_exploitation" || cluster.exploit_maturity === "weaponized_kev") score += 6;
    else if ((cluster.max_cvss || 0) >= 8.5) score += 4;
  }

  return {
    profile_id: profile.id,
    profile_name: profile.name,
    score: Math.round(Math.min(100, score) * 10) / 10,
    matched_reasons: reasons.slice(0, 6),
  };
}

async function ensureStaticData() {
  if (staticCache) return staticCache;
  const bust = `?v=${encodeURIComponent(window.ASTIC_SITE_META?.generated_at || "1")}`;
  const optJson = (u, fallback) => fetch(u).then((r) => (r.ok ? r.json() : fallback)).catch(() => fallback);
  const [meta, stats, clusters, defaultSources, digests, alerts, misp, defaultIocs, adversary, hunts, kev, integrations, malware, stix, clusterIocs] = await Promise.all([
    fetch(`./api-data/meta.json${bust}`).then((r) => r.json()),
    fetch(`./api-data/stats.json${bust}`).then((r) => r.json()),
    fetch(`./api-data/clusters.json${bust}`).then((r) => r.json()),
    fetch(`./api-data/sources.json${bust}`).then((r) => r.json()),
    fetch(`./api-data/digests.json${bust}`).then((r) => r.json()),
    fetch(`./api-data/alerts.json${bust}`).then((r) => r.json()),
    fetch(`./api-data/misp.json${bust}`).then((r) => r.json()),
    optJson(`./api-data/iocs.json${bust}`, []),
    optJson(`./api-data/adversary.json${bust}`, { profile: { org_domains: [], sectors: [], peer_keywords: [] }, ransomware: [], exposures: [] }),
    optJson(`./api-data/hunts.json${bust}`, {}),
    optJson(`./api-data/kev.json${bust}`, { total_kev: 0, cves: [], bulletins: [] }),
    optJson(`./api-data/integrations.json${bust}`, []),
    optJson(`./api-data/malware.json${bust}`, []),
    optJson(`./api-data/stix.json${bust}`, { by_cluster: {}, bundle: {}, iocs_bundle: {} }),
    optJson(`./api-data/cluster-iocs.json${bust}`, {}),
  ]);

  let sources = defaultSources;
  let rules = alerts.rules || [];
  let iocs = defaultIocs || [];
  let profile = adversary.profile || { org_domains: ["corp.example"], sectors: ["Technology", "Financial"], peer_keywords: [] };
  let exposures = adversary.exposures || [];
  let clientProfiles = [];
  let ackedIds = new Set();
  try {
    const savedSrc = localStorage.getItem(STATIC_SOURCES_KEY);
    if (savedSrc) sources = JSON.parse(savedSrc);
    const savedRules = localStorage.getItem(STATIC_RULES_KEY);
    if (savedRules) rules = JSON.parse(savedRules);
    const savedAcks = localStorage.getItem(STATIC_ACKS_KEY);
    if (savedAcks) ackedIds = new Set(JSON.parse(savedAcks));
    const savedIocs = localStorage.getItem(STATIC_IOCS_KEY);
    if (savedIocs) iocs = JSON.parse(savedIocs);
    const savedProfile = localStorage.getItem(STATIC_PROFILE_KEY);
    if (savedProfile) profile = JSON.parse(savedProfile);
    const savedExposures = localStorage.getItem(STATIC_EXPOSURES_KEY);
    if (savedExposures) exposures = JSON.parse(savedExposures);
    const savedClientProfiles = localStorage.getItem(STATIC_CLIENT_PROFILES_KEY);
    if (savedClientProfiles) clientProfiles = JSON.parse(savedClientProfiles);
  } catch {
    // ignore storage errors
  }
  const events = (alerts.events || []).map((e) => ({
    ...e,
    acknowledged: e.acknowledged || ackedIds.has(e.id),
  }));

  staticCache = {
    meta,
    stats,
    clusters,
    defaultSources,
    sources,
    digests,
    rules,
    events,
    misp,
    stix,
    malware,
    clusterIocs,
    iocs,
    profile,
    ransomware: adversary.ransomware || [],
    exposures,
    hunts,
    kev,
    integrations,
    clientProfiles,
  };
  return staticCache;
}

function persistStaticSandbox() {
  if (!staticCache) return;
  try {
    localStorage.setItem(STATIC_SOURCES_KEY, JSON.stringify(staticCache.sources));
    localStorage.setItem(STATIC_RULES_KEY, JSON.stringify(staticCache.rules));
    const acked = staticCache.events.filter((e) => e.acknowledged).map((e) => e.id);
    localStorage.setItem(STATIC_ACKS_KEY, JSON.stringify(acked));
    localStorage.setItem(STATIC_IOCS_KEY, JSON.stringify(staticCache.iocs));
    localStorage.setItem(STATIC_PROFILE_KEY, JSON.stringify(staticCache.profile));
    localStorage.setItem(STATIC_EXPOSURES_KEY, JSON.stringify(staticCache.exposures));
    localStorage.setItem(STATIC_CLIENT_PROFILES_KEY, JSON.stringify(staticCache.clientProfiles || []));
  } catch {
    // ignore storage errors
  }
}

async function staticApiFetch(path, options = {}) {
  const data = await ensureStaticData();
  const method = (options.method || "GET").toUpperCase();
  const parsed = new URL(path, window.location.href);
  const p = parsed.pathname;
  const qs = parsed.searchParams;
  const body = options.body ? JSON.parse(options.body) : {};

  if (p === "/api/auth/providers") {
    return {
      auth_enabled: false,
      local_enabled: false,
      bootstrap_required: false,
      allow_self_registration: false,
      okta_enabled: false,
      okta_issuer: "",
    };
  }

  if (p === "/api/stats") {
    const nowIso = new Date().toISOString();
    const enabledCount = data.sources.filter((s) => s.enabled).length;
    const unacked = data.events.filter((e) => !e.acknowledged).length;
    const activeIocs = data.iocs.filter((i) => i.status === "active" && i.expires_at > nowIso).length;
    const expiredIocs = data.iocs.length - activeIocs;
    const openExp = data.exposures.filter((e) => e.status !== "resolved").length;
    return {
      ...data.stats,
      total_sources: data.sources.length,
      enabled_sources: enabledCount,
      unacknowledged_alerts: unacked,
      alert_rules_count: data.rules.length,
      active_iocs_count: activeIocs,
      expired_iocs_count: expiredIocs,
      ransomware_victims_count: data.ransomware.length,
      open_exposures_count: openExp,
      last_ingest_at: data.meta.generated_at || data.stats.last_ingest_at,
    };
  }

  if (p === "/api/scheduler") {
    return {
      running: true,
      check_interval_seconds: 21600,
      last_poll_at: data.meta.generated_at,
      last_poll_summary: "GitHub Actions refreshes live feeds every 6h",
      due_source_count: 0,
      enabled_sources: data.sources.filter((s) => s.enabled).length,
    };
  }

  if (p === "/api/scheduler/start" || p === "/api/scheduler/stop" || p === "/api/scheduler/run-due") {
    return {
      running: true,
      check_interval_seconds: 21600,
      last_poll_at: data.meta.generated_at,
      last_poll_summary: "GitHub Actions refreshes live feeds every 6h",
      summary: "Offline static snapshot active (auto-refreshed every 6h via GitHub Actions).",
      due_source_count: 0,
      enabled_sources: data.sources.filter((s) => s.enabled).length,
    };
  }

  if (p === "/api/clusters") {
    let list = [...data.clusters];
    const q = (qs.get("search") || "").trim().toLowerCase();
    const cat = qs.get("category") || "";
    const vec = qs.get("attack_vector") || "";
    const mat = qs.get("exploit_maturity") || "";
    const kevOnly = qs.get("kev_only") === "true";
    const minCvss = qs.get("min_cvss") ? parseFloat(qs.get("min_cvss")) : null;
    const minEpss = qs.get("min_epss") ? parseFloat(qs.get("min_epss")) : null;
    const profileId = qs.get("profile_id") ? Number(qs.get("profile_id")) : null;
    const relevantOnly = qs.get("relevant_only") === "true";
    const sort = qs.get("sort") || "priority";

    if (q) {
      list = list.filter((c) =>
        [
          c.title,
          c.summary,
          c.primary_attack_vector,
          ...(c.cves || []),
          ...(c.vendors || []),
          ...(c.threat_actors || []),
          ...(c.mitre_techniques || []),
        ]
          .join(" ")
          .toLowerCase()
          .includes(q)
      );
    }
    if (cat) list = list.filter((c) => (c.categories || []).includes(cat));
    if (vec) list = list.filter((c) => c.primary_attack_vector === vec || (c.attack_vectors || []).includes(vec));
    if (mat) list = list.filter((c) => c.exploit_maturity === mat);
    if (kevOnly) list = list.filter((c) => c.has_kev);
    if (minCvss !== null) list = list.filter((c) => c.max_cvss !== null && c.max_cvss >= minCvss);
    if (minEpss !== null) list = list.filter((c) => c.max_epss !== null && c.max_epss >= minEpss);

    const activeProf = profileId ? (data.clientProfiles || []).find((pr) => pr.id === profileId) : null;
    if (activeProf) {
      list = list.map((c) => ({ ...c, relevance: scoreClusterRelevanceJS(c, activeProf) }));
      if (relevantOnly) {
        list = list.filter((c) => c.relevance && c.relevance.score > 0);
      }
    } else {
      list = list.map((c) => ({ ...c, relevance: null }));
    }

    if (sort === "relevance") {
      list.sort(
        (a, b) =>
          (b.relevance?.score ?? 0) - (a.relevance?.score ?? 0) ||
          (b.priority_score ?? 0) - (a.priority_score ?? 0) ||
          parseTimestampMs(b.last_seen) - parseTimestampMs(a.last_seen)
      );
    } else if (sort === "combined") {
      list.sort((a, b) => {
        const ca = (a.priority_score ?? 0) * 0.55 + (a.relevance?.score ?? 0) * 0.45;
        const cb = (b.priority_score ?? 0) * 0.55 + (b.relevance?.score ?? 0) * 0.45;
        return cb - ca || (b.priority_score ?? 0) - (a.priority_score ?? 0);
      });
    } else if (sort === "recent") {
      list.sort(
        (a, b) =>
          parseTimestampMs(b.last_seen || b.last_seen_at) - parseTimestampMs(a.last_seen || a.last_seen_at) ||
          (b.priority_score ?? 0) - (a.priority_score ?? 0)
      );
    } else if (sort === "newest") {
      list.sort(
        (a, b) =>
          parseTimestampMs(b.first_seen || b.first_seen_at || b.last_seen) -
            parseTimestampMs(a.first_seen || a.first_seen_at || a.last_seen) ||
          (b.priority_score ?? 0) - (a.priority_score ?? 0)
      );
    } else if (sort === "cvss") {
      list.sort((a, b) => (b.max_cvss ?? -1) - (a.max_cvss ?? -1) || (b.priority_score ?? 0) - (a.priority_score ?? 0));
    } else if (sort === "epss") {
      list.sort((a, b) => (b.max_epss ?? -1) - (a.max_epss ?? -1) || (b.priority_score ?? 0) - (a.priority_score ?? 0));
    } else if (sort === "sources") {
      list.sort((a, b) => (b.source_count ?? 0) - (a.source_count ?? 0) || (b.priority_score ?? 0) - (a.priority_score ?? 0));
    } else {
      list.sort(
        (a, b) =>
          (b.priority_score ?? 0) - (a.priority_score ?? 0) ||
          parseTimestampMs(b.last_seen) - parseTimestampMs(a.last_seen)
      );
    }
    return list;
  }

  const clusterMatch = p.match(/^\/api\/clusters\/(\d+)$/);
  if (clusterMatch) {
    const cid = Number(clusterMatch[1]);
    const found = data.clusters.find((c) => c.id === cid);
    if (!found) throw new Error("Cluster not found");
    const profileId = qs.get("profile_id") ? Number(qs.get("profile_id")) : null;
    const activeProf = profileId ? (data.clientProfiles || []).find((pr) => pr.id === profileId) : null;
    return activeProf ? { ...found, relevance: scoreClusterRelevanceJS(found, activeProf) } : { ...found, relevance: null };
  }

  if (p === "/api/sources" && method === "GET") {
    return [...data.sources];
  }

  if (p === "/api/sources" && method === "POST") {
    const nextId = data.sources.reduce((m, s) => Math.max(m, s.id || 0), 0) + 1;
    const created = {
      id: nextId,
      name: body.name || "Custom Feed",
      url: body.url || "",
      category: body.category || "news",
      feed_type: body.feed_type || "rss",
      enabled: body.enabled !== false,
      trust_weight: Number(body.trust_weight ?? 1.1),
      poll_interval_minutes: Number(body.poll_interval_minutes ?? 60),
      tags: Array.isArray(body.tags) ? body.tags : [],
      article_count: 0,
      last_status: "ok",
      last_fetched_at: new Date().toISOString(),
      last_error: null,
    };
    data.sources.push(created);
    persistStaticSandbox();
    return created;
  }

  if (p === "/api/sources/test" && method === "POST") {
    const rawUrl = String(body.url || "").trim();
    if (!/^https?:\/\//i.test(rawUrl)) {
      return { ok: false, error: "URL must start with http:// or https://", entry_count: 0 };
    }
    return {
      ok: true,
      title: new URL(rawUrl).hostname,
      entry_count: 10,
      sample_titles: ["Browser sandbox validation passed (live RSS fetch runs in GitHub Actions / local server)"],
    };
  }

  if (p === "/api/sources/reset-defaults" && method === "POST") {
    const existingUrls = new Set(data.sources.map((s) => s.url));
    let added = 0;
    for (const s of data.defaultSources) {
      if (!existingUrls.has(s.url)) {
        data.sources.push({ ...s });
        added += 1;
      }
    }
    persistStaticSandbox();
    return { added };
  }

  const srcMatch = p.match(/^\/api\/sources\/(\d+)$/);
  if (srcMatch) {
    const sid = Number(srcMatch[1]);
    const idx = data.sources.findIndex((s) => s.id === sid);
    if (idx === -1) throw new Error("Source not found");
    if (method === "PUT") {
      data.sources[idx] = { ...data.sources[idx], ...body };
      persistStaticSandbox();
      return data.sources[idx];
    }
    if (method === "DELETE") {
      data.sources.splice(idx, 1);
      persistStaticSandbox();
      return null;
    }
  }

  const digestMatch = p.match(/^\/api\/digests\/([a-z0-9_]+)$/i);
  if (digestMatch) {
    const raw = digestMatch[1].toLowerCase();
    const key = raw === "3d" || raw === "72h" ? "trend_3d" : raw === "24h" ? "daily" : raw === "7d" ? "weekly" : raw;
    const base = data.digests[key] || data.digests.trend_3d;
    const fmt = qs.get("format") || "markdown";
    if (fmt === "json") {
      return {
        ...base,
        format: "json",
        content: JSON.stringify({ analytics: base.analytics, clusters: base.clusters }, null, 2),
      };
    }
    if (fmt === "html") {
      return { ...base, format: "html", content: base.html_content || base.content };
    }
    return base;
  }

  if (p === "/api/alerts/rules" && method === "GET") return [...data.rules];
  if (p === "/api/alerts/rules" && method === "POST") {
    const nextId = data.rules.reduce((m, r) => Math.max(m, r.id || 0), 0) + 1;
    const created = { id: nextId, match_count: 0, enabled: true, ...body };
    data.rules.push(created);
    persistStaticSandbox();
    return created;
  }
  const ruleMatch = p.match(/^\/api\/alerts\/rules\/(\d+)$/);
  if (ruleMatch) {
    const rid = Number(ruleMatch[1]);
    const idx = data.rules.findIndex((r) => r.id === rid);
    if (idx === -1) throw new Error("Alert rule not found");
    if (method === "PUT") {
      data.rules[idx] = { ...data.rules[idx], ...body };
      persistStaticSandbox();
      return data.rules[idx];
    }
    if (method === "DELETE") {
      data.rules.splice(idx, 1);
      persistStaticSandbox();
      return null;
    }
  }

  if (p === "/api/alerts/events" && method === "GET") return [...data.events];
  const ackMatch = p.match(/^\/api\/alerts\/events\/(\d+)\/ack$/);
  if (ackMatch && method === "POST") {
    const eid = Number(ackMatch[1]);
    const ev = data.events.find((e) => e.id === eid);
    if (ev) ev.acknowledged = true;
    persistStaticSandbox();
    return ev || { ok: true };
  }
  if (p === "/api/alerts/events/ack-all" && method === "POST") {
    let count = 0;
    for (const ev of data.events) {
      if (!ev.acknowledged) {
        ev.acknowledged = true;
        count += 1;
      }
    }
    persistStaticSandbox();
    return { acknowledged: count };
  }
  if (p === "/api/alerts/evaluate" && method === "POST") {
    return { rules_evaluated: data.rules.length, new_alerts: 0, notifications_sent: 0 };
  }
  if (p === "/api/alerts/rules/seed-starters" && method === "POST") {
    return { added: 0 };
  }

  if (p === "/api/sources/quality" && method === "GET") {
    const gradeCounts = { A: 0, B: 0, C: 0, D: 0, F: 0 };
    let unhealthy = 0;
    let stale = 0;
    const items = (data.sources || []).map((s) => {
      const q = s.quality || { grade: "B", score: 80, freshness_status: "fresh" };
      gradeCounts[q.grade] = (gradeCounts[q.grade] || 0) + 1;
      if (q.grade === "F" || (q.consecutive_failures || 0) >= 3 || q.freshness_status === "failing") unhealthy += 1;
      if (q.freshness_status === "stale") stale += 1;
      return { id: s.id, name: s.name, category: s.category, feed_type: s.feed_type, enabled: s.enabled, quality: q };
    });
    return {
      total_sources: items.length,
      grade_counts: gradeCounts,
      unhealthy_count: unhealthy,
      stale_count: stale,
      sources: items,
    };
  }

  const clusterIocsMatch = p.match(/^\/api\/clusters\/(\d+)\/iocs$/);
  if (clusterIocsMatch && method === "GET") {
    const cid = clusterIocsMatch[1];
    if (data.clusterIocs && Array.isArray(data.clusterIocs[cid])) return data.clusterIocs[cid];
    const nowIso = new Date().toISOString();
    return (data.iocs || []).filter((i) => String(i.cluster_id) === cid && i.status === "active" && i.expires_at > nowIso);
  }

  if (p === "/api/malware-families" && method === "GET") {
    const q = (qs.get("search") || "").trim().toLowerCase();
    const plat = (qs.get("platform") || "").trim().toLowerCase();
    const activeOnly = qs.get("active_only") === "true";
    const lim = parseInt(qs.get("limit") || "200", 10) || 200;
    return (data.malware || [])
      .filter((m) => {
        if (plat && (m.platform || "").toLowerCase() !== plat) return false;
        if (activeOnly && (m.cluster_count || 0) + (m.ioc_count || 0) === 0) return false;
        if (!q) return true;
        return [m.name, m.common_name, ...(m.aliases || []), ...(m.actors || []), m.description || ""]
          .join(" ")
          .toLowerCase()
          .includes(q);
      })
      .slice(0, lim);
  }

  if (p === "/api/iocs/import-stix" && method === "POST") {
    throw new Error("STIX 2.1 import requires a live ASTIC server (offline GitHub Pages snapshot is read-only).");
  }

  const huntMatch = p.match(/^\/api\/clusters\/(\d+)\/hunt-cql$/);
  if (huntMatch) {
    const cid = huntMatch[1];
    if (data.hunts && data.hunts[cid]) return data.hunts[cid];
    const found = data.clusters.find((c) => String(c.id) === cid);
    return {
      cluster_id: Number(cid),
      cluster_title: found?.title || `Cluster #${cid}`,
      title: `Hunt: ${found?.primary_attack_vector || "Behavioral Triage"}`,
      hypothesis: found?.summary || "Behavioral CrowdStrike LogScale CQL hunt.",
      pyramid_focus: "Level 6 — TTPs & Behavioral Detection",
      data_sources: ["ProcessRollup2", "NetworkConnectIP4", "DnsRequest"],
      mitre_techniques: found?.mitre_techniques || [],
      cves: found?.cves || [],
      active_ioc_count: 0,
      cql_query: '#event_simpleName=ProcessRollup2 | groupBy([ComputerName, FileName, CommandLine], function=[count()]) | sort(_count, order=desc, limit=50)',
      ioc_sweep_cql: null,
      tuning_notes: ["Scope to affected asset groups and correlate with Sigma/YARA detections."],
      generated_by: "deterministic_template",
      generated_at: new Date().toISOString(),
    };
  }

  if (p === "/api/kev" && method === "GET") {
    const sort = qs.get("sort") || "recent";
    const cves = [...(data.kev?.cves || [])];
    if (sort === "recent") {
      cves.sort((a, b) => (b.kev_date_added || "").localeCompare(a.kev_date_added || "") || (b.cvss_score ?? -1) - (a.cvss_score ?? -1));
    } else if (sort === "cvss") {
      cves.sort((a, b) => (b.cvss_score ?? -1) - (a.cvss_score ?? -1) || (b.epss_score ?? -1) - (a.epss_score ?? -1));
    } else {
      cves.sort((a, b) => (b.epss_score ?? -1) - (a.epss_score ?? -1) || (b.cvss_score ?? -1) - (a.cvss_score ?? -1));
    }
    return {
      total_kev: cves.length,
      cves,
      bulletins: data.kev?.bulletins || [],
    };
  }

  if (p === "/api/iocs" && method === "GET") {
    const nowIso = new Date().toISOString();
    const includeExp = qs.get("include_expired") === "true";
    const typeFilter = qs.get("ioc_type") || "";
    const q = (qs.get("search") || "").trim().toLowerCase();
    return data.iocs
      .map((i) => {
        const isExp = i.status === "expired" || (i.status === "active" && i.expires_at <= nowIso);
        return { ...i, is_expired: isExp, status: i.status === "revoked" ? "revoked" : isExp ? "expired" : "active" };
      })
      .filter((i) => (includeExp || i.status === "active") && (!typeFilter || i.ioc_type === typeFilter) && (!q || [i.value, i.malware_family, i.threat_actor, i.source_name, ...(i.tags || [])].join(" ").toLowerCase().includes(q)));
  }

  if (p === "/api/iocs" && method === "POST") {
    const ttlMap = { ip: 7, cidr: 30, url: 14, domain: 30, sha256: 30, md5: 30, sha1: 30, ja3: 30 };
    const ttl = Number(body.ttl_days || ttlMap[body.ioc_type] || 14);
    const now = new Date();
    const exp = new Date(now.getTime() + ttl * 86400000).toISOString().replace(/\.\d+Z$/, "Z");
    const nextId = data.iocs.reduce((m, x) => Math.max(m, x.id || 0), 0) + 1;
    const created = {
      id: nextId,
      ioc_type: body.ioc_type,
      value: body.value,
      confidence: Number(body.confidence ?? 80),
      pyramid_level: body.ioc_type === "ip" || body.ioc_type === "cidr" ? 2 : body.ioc_type === "domain" || body.ioc_type === "url" ? 3 : body.ioc_type === "ja3" ? 4 : 1,
      pyramid_label: body.ioc_type === "ip" || body.ioc_type === "cidr" ? "IP Addresses (Easy)" : body.ioc_type === "ja3" ? "Network Artifacts (Annoying)" : "Indicator",
      malware_family: body.malware_family || null,
      threat_actor: body.threat_actor || null,
      attack_vector: "C2 & Malware Tradecraft",
      mitre_techniques: [],
      source_name: "Pages Browser Sandbox",
      reference_url: null,
      cluster_id: null,
      tags: body.tags || [],
      first_seen_at: now.toISOString().replace(/\.\d+Z$/, "Z"),
      last_seen_at: now.toISOString().replace(/\.\d+Z$/, "Z"),
      expires_at: exp,
      ttl_days: ttl,
      status: "active",
      is_expired: false,
    };
    data.iocs.unshift(created);
    persistStaticSandbox();
    return created;
  }

  const iocStatusMatch = p.match(/^\/api\/iocs\/(\d+)\/status$/);
  if (iocStatusMatch && method === "POST") {
    const id = Number(iocStatusMatch[1]);
    const st = qs.get("status") || "expired";
    const item = data.iocs.find((x) => x.id === id);
    if (item) {
      item.status = st;
      item.is_expired = st !== "active";
      if (st === "active") {
        item.expires_at = new Date(Date.now() + Math.max(7, item.ttl_days || 14) * 86400000).toISOString().replace(/\.\d+Z$/, "Z");
      }
      persistStaticSandbox();
    }
    return item || {};
  }

  const iocDelMatch = p.match(/^\/api\/iocs\/(\d+)$/);
  if (iocDelMatch && method === "DELETE") {
    const id = Number(iocDelMatch[1]);
    const idx = data.iocs.findIndex((x) => x.id === id);
    if (idx !== -1) {
      data.iocs.splice(idx, 1);
      persistStaticSandbox();
    }
    return null;
  }

  if (p === "/api/adversary/profile" && method === "GET") return { ...data.profile };
  if (p === "/api/adversary/profile" && method === "PUT") {
    data.profile = { ...data.profile, ...body, updated_at: new Date().toISOString() };
    persistStaticSandbox();
    return { ...data.profile };
  }

  if (p === "/api/adversary/ransomware" && method === "GET") {
    const profileOnly = qs.get("profile_only") === "true";
    const q = (qs.get("search") || "").trim().toLowerCase();
    const sectors = (data.profile.sectors || []).map((s) => s.toLowerCase());
    const peers = (data.profile.peer_keywords || []).map((k) => k.toLowerCase());
    const domains = (data.profile.org_domains || []).map((d) => d.toLowerCase());
    return data.ransomware
      .map((v) => {
        const hay = `${v.victim_name} ${v.sector} ${v.description || ""} ${v.website || ""}`.toLowerCase();
        const sec = (v.sector || "").toLowerCase();
        const hit = sectors.some((s) => s && (sec.includes(s) || s.includes(sec))) || peers.some((k) => k && hay.includes(k)) || domains.some((d) => d && hay.includes(d));
        return { ...v, matches_org_profile: hit };
      })
      .filter((v) => (!profileOnly || v.matches_org_profile) && (!q || `${v.victim_name} ${v.group_name} ${v.sector} ${v.description || ""}`.toLowerCase().includes(q)));
  }

  if (p === "/api/adversary/exposures" && method === "GET") return [...data.exposures];
  if (p === "/api/adversary/exposures" && method === "POST") {
    const nextId = data.exposures.reduce((m, x) => Math.max(m, x.id || 0), 0) + 1;
    const created = { id: nextId, status: "open", observed_at: new Date().toISOString().replace(/\.\d+Z$/, "Z"), source_name: "Pages Sandbox", ...body };
    data.exposures.unshift(created);
    persistStaticSandbox();
    return created;
  }
  const expStatusMatch = p.match(/^\/api\/adversary\/exposures\/(\d+)\/status$/);
  if (expStatusMatch && method === "POST") {
    const id = Number(expStatusMatch[1]);
    const item = data.exposures.find((x) => x.id === id);
    if (item) {
      item.status = qs.get("status") || "resolved";
      persistStaticSandbox();
    }
    return item || {};
  }
  if (p === "/api/adversary/exposures/check-domain" && method === "POST") {
    return { ok: false, domain: qs.get("domain") || "", error: "Live Hudson Rock OSINT queries require the ASTIC backend server (blocked by browser CORS in offline static snapshots)." };
  }

  if (p === "/api/iocs/enrich" && method === "POST") {
    return { enriched_count: 0 };
  }

  if (p === "/api/integrations" && method === "GET") {
    return [...(data.integrations || [])];
  }
  if (p.startsWith("/api/integrations/")) {
    throw new Error("Saving or testing live API keys requires a self-hosted / local ASTIC server (keys are never stored in public GitHub Pages snapshots). See the GitHub Actions Secret steps below.");
  }

  if (p === "/api/profiles" && method === "GET") {
    return [...(data.clientProfiles || [])];
  }
  if (p === "/api/profiles" && method === "POST") {
    const list = data.clientProfiles || [];
    const nextId = list.reduce((m, x) => Math.max(m, x.id || 0), 0) + 1;
    const now = new Date().toISOString().replace(/\.\d+Z$/, "Z");
    const created = {
      id: nextId,
      name: String(body.name || "Untitled Profile").trim(),
      description: String(body.description || "").trim(),
      sectors: Array.isArray(body.sectors) ? body.sectors : [],
      countries: Array.isArray(body.countries) ? body.countries : [],
      vendors: Array.isArray(body.vendors) ? body.vendors : [],
      products: Array.isArray(body.products) ? body.products : [],
      domains: Array.isArray(body.domains) ? body.domains : [],
      keywords: Array.isArray(body.keywords) ? body.keywords : [],
      created_at: now,
      updated_at: now,
    };
    list.push(created);
    data.clientProfiles = list;
    persistStaticSandbox();
    return created;
  }
  const profMatch = p.match(/^\/api\/profiles\/(\d+)$/);
  if (profMatch) {
    const pid = Number(profMatch[1]);
    const list = data.clientProfiles || [];
    const idx = list.findIndex((x) => x.id === pid);
    if (idx === -1) throw new Error("Client profile not found");
    if (method === "PUT") {
      list[idx] = { ...list[idx], ...body, updated_at: new Date().toISOString().replace(/\.\d+Z$/, "Z") };
      persistStaticSandbox();
      return list[idx];
    }
    if (method === "DELETE") {
      list.splice(idx, 1);
      persistStaticSandbox();
      return null;
    }
  }

  if (p === "/api/ingest" || p === "/api/demo/seed") {
    staticCache = null;
    await ensureStaticData();
    return {
      duration_seconds: 0.1,
      sources_processed: staticCache.sources.length,
      sources_succeeded: staticCache.sources.filter((s) => s.enabled).length,
      sources_failed: 0,
      new_articles: 0,
      cves_enriched: 0,
      clusters_built: staticCache.clusters.length,
      articles_seeded: 0,
    };
  }

  return {};
}

async function apiFetch(path, options = {}) {
  if (window.ASTIC_STATIC_MODE) {
    return staticApiFetch(path, options);
  }
  const resp = await fetch(path, {
    credentials: "same-origin",
    headers: { "Content-Type": "application/json", ...(options.headers || {}) },
    ...options,
  });
  if (resp.status === 204) return null;
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) {
    const err = new Error(data.detail || `Request failed (${resp.status})`);
    err.status = resp.status;
    if (resp.status === 401 && !path.startsWith("/api/auth/")) {
      showAuthGate("Your session expired. Please sign in again.");
    }
    throw err;
  }
  return data;
}

async function loadAll() {
  await loadClientProfiles();
  await Promise.all([loadStats(), loadClusters(), loadSources(), loadAlerts()]);
}

async function loadStats() {
  state.stats = await apiFetch("/api/stats");
  renderStats();
  renderSidebarFilters();
}

async function loadClusters() {
  const params = new URLSearchParams();
  const f = state.filters;
  if (f.search.trim()) params.set("search", f.search.trim());
  if (f.category) params.set("category", f.category);
  if (f.attack_vector) params.set("attack_vector", f.attack_vector);
  if (f.kev_only) params.set("kev_only", "true");
  if (f.min_cvss) params.set("min_cvss", f.min_cvss);
  if (f.min_epss) params.set("min_epss", f.min_epss);
  if (f.exploit_maturity) params.set("exploit_maturity", f.exploit_maturity);
  if (state.activeProfileId) {
    params.set("profile_id", String(state.activeProfileId));
    if (f.relevant_only) params.set("relevant_only", "true");
  }
  params.set("sort", f.sort);

  state.clusters = await apiFetch(`/api/clusters?${params.toString()}`);
  updateMobileFiltersBadge();
  renderClusters();
}

async function loadSources() {
  state.sources = await apiFetch("/api/sources");
  renderSourcesTable();
}

async function loadScheduler() {
  state.scheduler = await apiFetch("/api/scheduler");
  renderSchedulerBar();
}

async function loadAlerts() {
  const [rules, events] = await Promise.all([
    apiFetch("/api/alerts/rules"),
    apiFetch("/api/alerts/events?limit=100"),
  ]);
  state.alertRules = rules;
  state.alertEvents = events;
  renderAlertsUI();
}

function renderStats() {
  const s = state.stats;
  if (!s) return;
  $("stat-clusters").textContent = String(s.total_clusters);
  $("stat-critical").textContent = String(s.critical_clusters);
  $("stat-kev").textContent = String(s.kev_clusters);
  $("stat-sources").textContent = `${s.enabled_sources}/${s.total_sources}`;
  $("last-ingest-label").textContent = s.last_ingest_at
    ? `Last sync: ${relativeTime(s.last_ingest_at)}`
    : "Not synced yet";

  const badge = $("alerts-badge");
  const unread = s.unacknowledged_alerts || 0;
  badge.textContent = String(unread);
  badge.classList.toggle("hidden", unread === 0);

  const iocBadge = $("iocs-badge");
  if (iocBadge) {
    const activeIocs = s.active_iocs_count || 0;
    iocBadge.textContent = String(activeIocs);
    iocBadge.classList.toggle("hidden", activeIocs === 0);
  }

  const expBadge = $("exposures-badge");
  const openExp = s.open_exposures_count || 0;
  if (expBadge) {
    expBadge.textContent = String(openExp);
    expBadge.classList.toggle("hidden", openExp === 0);
  }

  const mobileMenuBadge = $("mobile-menu-badge");
  if (mobileMenuBadge) {
    const attention = unread + openExp;
    mobileMenuBadge.textContent = String(attention);
    mobileMenuBadge.classList.toggle("hidden", attention === 0);
  }
}

function renderSidebarFilters() {
  const s = state.stats;
  if (!s) return;

  const catList = $("category-list");
  const catItems = [
    { key: "", label: "All Streams", count: s.total_clusters },
    ...Object.entries(CATEGORY_LABELS).map(([key, label]) => ({
      key,
      label,
      count: s.by_category[key] || 0,
    })),
  ];
  catList.innerHTML = catItems
    .map(
      (item) => `
      <li>
        <button
          type="button"
          class="nav-item-btn ${state.filters.category === item.key ? "active" : ""}"
          data-category="${escapeHtml(item.key)}"
        >
          <span>${escapeHtml(item.label)}</span>
          <span class="nav-count">${item.count}</span>
        </button>
      </li>`
    )
    .join("");

  catList.querySelectorAll("button").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.filters.category = btn.dataset.category || "";
      renderSidebarFilters();
      loadClusters();
    });
  });

  const vecList = $("vector-list");
  const vecEntries = Object.entries(s.by_attack_vector || {});
  if (vecEntries.length === 0) {
    vecList.innerHTML = `<li class="muted-text" style="padding:4px 8px;font-size:12px;">No vectors indexed yet</li>`;
  } else {
    vecList.innerHTML = vecEntries
      .map(
        ([vec, count]) => `
        <li>
          <button
            type="button"
            class="nav-item-btn ${state.filters.attack_vector === vec ? "active" : ""}"
            data-vector="${escapeHtml(vec)}"
          >
            <span>${escapeHtml(vec)}</span>
            <span class="nav-count">${count}</span>
          </button>
        </li>`
      )
      .join("");

    vecList.querySelectorAll("button").forEach((btn) => {
      btn.addEventListener("click", () => {
        const v = btn.dataset.vector || "";
        state.filters.attack_vector = state.filters.attack_vector === v ? "" : v;
        renderSidebarFilters();
        loadClusters();
      });
    });
  }
}

function renderClusters() {
  const list = $("cluster-list");
  const countEl = $("stream-count");
  const clusters = state.clusters;

  countEl.textContent = `${clusters.length} correlated threat ${clusters.length === 1 ? "cluster" : "clusters"}`;

  if (!clusters.length) {
    list.innerHTML = `
      <div class="empty-state">
        <h3>No Threat Clusters to Display</h3>
        <p>
          Refresh your configured RSS feeds to pull live intelligence, adjust your active filters,
          or load the built-in sample CTI dataset to inspect multi-source clustering and CVSS/EPSS/KEV scoring.
        </p>
        <div class="empty-actions">
          <button id="empty-btn-demo" class="btn btn-primary" type="button">Load Sample Intel</button>
          <button id="empty-btn-ingest" class="btn btn-secondary" type="button">Refresh Live Feeds</button>
        </div>
      </div>`;
    $("empty-btn-demo")?.addEventListener("click", handleSeedDemo);
    $("empty-btn-ingest")?.addEventListener("click", handleIngest);
    return;
  }

  list.innerHTML = clusters
    .map((c) => {
      const cvssStr = c.max_cvss !== null && c.max_cvss !== undefined ? c.max_cvss.toFixed(1) : "—";
      const epssStr = c.max_epss !== null && c.max_epss !== undefined ? `${(c.max_epss * 100).toFixed(1)}%` : "—";
      const matLabel = MATURITY_LABELS[c.exploit_maturity] || c.exploit_maturity;
      const cats = (c.categories || []).map((k) => CATEGORY_LABELS[k] || k).join(" · ");

      const mitreById = Object.fromEntries((c.mitre_details || []).map((m) => [m.id, m]));
      const actorByName = Object.fromEntries((c.actor_profiles || []).map((p) => [p.name, p]));
      const malwareByName = Object.fromEntries(
        (c.malware_profiles || []).flatMap((m) => [
          [m.name.toLowerCase(), m],
          [m.common_name.toLowerCase(), m],
        ])
      );
      const pills = [
        ...(c.cves || []).slice(0, 4).map((id) => `<span class="pill pill-cve">${escapeHtml(id)}</span>`),
        ...(c.mitre_techniques || []).slice(0, 3).map((t) => {
          const md = mitreById[t];
          const tip = md ? `${md.id} — ${md.name} (${(md.tactics || []).join(", ")})` : t;
          return `<span class="pill pill-mitre" title="${escapeHtml(tip)}">${escapeHtml(t)}</span>`;
        }),
        ...(c.threat_actors || []).slice(0, 2).map((a) => {
          const ap = actorByName[a];
          const tip = ap && ap.country ? `${a} · ${ap.country}${ap.motivation ? ` · ${ap.motivation}` : ""} (ETDA Threat Group Card)` : `${a} (ETDA Threat Group Card)`;
          return `<span class="pill pill-actor" title="${escapeHtml(tip)}">${escapeHtml(a)}</span>`;
        }),
        ...(c.malware_families || []).slice(0, 2).map((mf) => {
          const mp = malwareByName[String(mf).toLowerCase()];
          const tip = mp ? `${mp.common_name} (${mp.platform || "multi"}) — Malpedia Encyclopedia` : `${mf} (Malpedia)`;
          return `<span class="pill pill-malware" title="${escapeHtml(tip)}">${escapeHtml(mp ? mp.common_name : mf)}</span>`;
        }),
        ...(c.vendors || []).slice(0, 3).map((v) => `<span class="pill">${escapeHtml(v)}</span>`),
      ].join("");

      const hasVcKev = (c.cve_details || []).some((d) => d.in_vulncheck_kev);
      const hasNuclei = (c.cve_details || []).some((d) => d.has_nuclei_template);
      const ssvcActive = (c.cve_details || []).some((d) => (d.ssvc_exploitation || "").toLowerCase() === "active");
      const rel = c.relevance;
      const relHtml =
        rel && rel.score > 0
          ? `<div class="relevance-row">
               <span class="relevance-badge" title="Profile Relevance Score (${escapeHtml(rel.profile_name)})">Relevance ${Math.round(rel.score)}/100</span>
               ${(rel.matched_reasons || []).slice(0, 3).map((r) => `<span class="pill pill-relevance">${escapeHtml(r)}</span>`).join("")}
             </div>`
          : "";

      return `
        <article class="cluster-card tier-${escapeHtml(c.severity_tier)}" data-cluster-id="${c.id}" tabindex="0">
          <div class="score-col">
            <div class="score-number">${Math.round(c.priority_score)}</div>
            <span class="tier-label">${escapeHtml(c.severity_tier)}</span>
          </div>

          <div class="cluster-body">
            <div class="cluster-kicker">
              <span class="vector-tag">${escapeHtml(c.primary_attack_vector)}</span>
              ${c.has_kev ? `<span class="kev-pill">CISA KEV</span>` : ""}
              ${hasVcKev ? `<span class="vckev-pill" title="Listed in VulnCheck Known Exploited Vulnerabilities">VC-KEV</span>` : ""}
              ${ssvcActive ? `<span class="ssvc-pill" title="CISA SSVC Exploitation: Active">SSVC: ACTIVE</span>` : ""}
              ${hasNuclei ? `<span class="nuclei-pill" title="ProjectDiscovery Nuclei detection template available">Nuclei</span>` : ""}
              ${(c.cves || []).length >= 2 ? `<span class="roundup-pill" title="Combined advisory covering multiple CVEs">Multi-CVE Roundup (${c.cves.length})</span>` : ""}
              <span class="muted-text">${escapeHtml(cats)}</span>
            </div>

            <h3 class="cluster-title">${escapeHtml(c.title)}</h3>
            ${relHtml}
            <p class="cluster-summary">${escapeHtml(c.summary)}</p>

            ${pills ? `<div class="entity-row">${pills}</div>` : ""}

            <div class="cluster-meta-line">
              <span>${c.source_count} ${c.source_count === 1 ? "source" : "sources"} (${c.article_count} ${c.article_count === 1 ? "item" : "items"})</span>
              <span>•</span>
              <span title="First published / seen: ${escapeHtml(formatUtcTimestamp(c.first_seen))}">First seen ${escapeHtml(formatShortDate(c.first_seen))}</span>
              <span>•</span>
              <span title="Last updated: ${escapeHtml(formatUtcTimestamp(c.last_seen))}">Updated ${relativeTime(c.last_seen)}</span>
              <span>•</span>
              <span class="mono-meta">${escapeHtml(c.clustering_method)}</span>
            </div>
          </div>

          <div class="telemetry-col">
            <div class="telemetry-grid">
              <div class="t-metric">
                <span class="t-metric-label">Max CVSS</span>
                <span class="t-metric-val">${cvssStr}</span>
              </div>
              <div class="t-metric">
                <span class="t-metric-label">Max EPSS</span>
                <span class="t-metric-val">${epssStr}</span>
              </div>
            </div>
            <div class="maturity-box">
              <span class="t-metric-label">Exploit Maturity</span>
              <span class="maturity-val mat-${escapeHtml(c.exploit_maturity)}">${escapeHtml(matLabel)}</span>
            </div>
            <div class="source-badge-line">
              <span>Inspect ${c.article_count} linked ${c.article_count === 1 ? "story" : "stories"}</span>
              <span>&rarr;</span>
            </div>
          </div>
        </article>`;
    })
    .join("");

  list.querySelectorAll(".cluster-card").forEach((card) => {
    const open = () => openClusterDrawer(Number(card.dataset.clusterId));
    card.addEventListener("click", open);
    card.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        open();
      }
    });
  });
}

async function openClusterDrawer(clusterId) {
  state.selectedClusterId = clusterId;
  const profParam = state.activeProfileId ? `?profile_id=${encodeURIComponent(state.activeProfileId)}` : "";
  const cluster = await apiFetch(`/api/clusters/${clusterId}${profParam}`);
  const tierEl = $("drawer-tier");
  tierEl.textContent = `${cluster.severity_tier.toUpperCase()} • ${Math.round(cluster.priority_score)}/100`;
  tierEl.className = `tier-badge ${cluster.severity_tier}`;
  $("drawer-method").textContent = `Clustered via ${cluster.clustering_method}`;

  const cveSection =
    cluster.cve_details && cluster.cve_details.length
      ? `
      <section>
        <h3 class="drawer-section-title">Vulnerability Telemetry (CVSS / EPSS / KEV / SSVC / Nuclei)</h3>
        <table class="cve-detail-table">
          <thead>
            <tr>
              <th>CVE</th>
              <th>CVSS</th>
              <th>EPSS</th>
              <th>KEV / SSVC / Maturity</th>
              <th>Details</th>
            </tr>
          </thead>
          <tbody>
            ${cluster.cve_details
              .map((d) => {
                const cvss = d.cvss_score !== null ? `${d.cvss_score.toFixed(1)} (${d.cvss_severity || ""})` : "—";
                const epss =
                  d.epss_score !== null
                    ? `${(d.epss_score * 100).toFixed(1)}% <span class="muted-text">(p${Math.round((d.epss_percentile || 0) * 100)})</span>`
                    : "—";
                const badges = [];
                if (d.in_kev) {
                  badges.push(`<span class="kev-pill">CISA KEV</span>`);
                }
                if (d.in_vulncheck_kev) {
                  badges.push(`<span class="vckev-pill">VC-KEV${d.vulncheck_xdb_count ? ` (${d.vulncheck_xdb_count} XDB)` : ""}</span>`);
                }
                if (d.ssvc_exploitation) {
                  badges.push(
                    `<span class="ssvc-pill" title="CISA SSVC: Exploitation=${escapeHtml(d.ssvc_exploitation)}, Automatable=${escapeHtml(d.ssvc_automatable || "?")}, Impact=${escapeHtml(d.ssvc_technical_impact || "?")}">SSVC: ${escapeHtml(d.ssvc_exploitation.toUpperCase())}${d.ssvc_automatable === "yes" ? " · AUTO" : ""}</span>`
                  );
                }
                if (!d.in_kev && !d.in_vulncheck_kev) {
                  badges.push(`<span class="mat-${escapeHtml(d.exploit_maturity)}">${escapeHtml(MATURITY_LABELS[d.exploit_maturity] || d.exploit_maturity)}</span>`);
                }
                const kev = `
                  <div style="display:flex;flex-direction:column;gap:4px;align-items:flex-start">
                    ${badges.join("")}
                    ${d.kev_due_date ? `<div class="muted-text">Due ${escapeHtml(d.kev_due_date)}</div>` : ""}
                  </div>`;
                const pocLinks = [
                  ...(d.has_nuclei_template && d.nuclei_template_url
                    ? [`<div><a href="${escapeHtml(d.nuclei_template_url)}" target="_blank" rel="noopener noreferrer" class="nuclei-link">Nuclei Detection Template ↗</a></div>`]
                    : []),
                  ...(d.poc_references || [])
                    .slice(0, 2)
                    .map((u) => `<div><a href="${escapeHtml(u)}" target="_blank" rel="noopener noreferrer">PoC / Exploit Ref ↗</a></div>`),
                ].join("");
                const affectedHtml = (d.affected_products || []).length
                  ? `<div class="mono-meta" style="margin-top:4px">Affected: ${escapeHtml(d.affected_products.slice(0, 4).join(", "))}</div>`
                  : "";
                return `
                  <tr>
                    <td class="pill-cve">${escapeHtml(d.cve_id)}</td>
                    <td class="mono-meta" style="color:var(--text-primary)">${escapeHtml(cvss)}</td>
                    <td class="mono-meta" style="color:var(--text-primary)">${epss}</td>
                    <td>${kev}</td>
                    <td>
                      ${d.vuln_name ? `<div style="font-weight:600;color:var(--text-primary);margin-bottom:3px">${escapeHtml(d.vuln_name)}</div>` : ""}
                      <div>${escapeHtml(d.description || "")}</div>
                      ${affectedHtml}
                      ${d.cvss_vector ? `<div class="mono-meta" style="margin-top:4px">${escapeHtml(d.cvss_vector)}</div>` : ""}
                      ${pocLinks}
                    </td>
                  </tr>`;
              })
              .join("")}
          </tbody>
        </table>
      </section>`
      : "";

  const articlesHtml = (cluster.articles || [])
    .map(
      (a) => `
      <div class="article-item">
        <div class="article-item-head">
          <span class="article-source">${escapeHtml(a.source_name)}</span>
          <span title="${escapeHtml(formatUtcTimestamp(a.published_at))}">${escapeHtml(CATEGORY_LABELS[a.source_category] || a.source_category)} • ${escapeHtml(formatShortDate(a.published_at))} (${relativeTime(a.published_at)})</span>
        </div>
        <a class="article-item-title" href="${escapeHtml(a.url)}" target="_blank" rel="noopener noreferrer">${escapeHtml(a.title)}</a>
        <p class="article-item-summary">${escapeHtml(a.summary)}</p>
      </div>`
    )
    .join("");

  const mitreSourceLabel = {
    explicit: "Explicit",
    inferred: "Behavioral",
    actor_profile: "Actor TTP",
  };
  const mitreDetails = cluster.mitre_details && cluster.mitre_details.length
    ? cluster.mitre_details
    : (cluster.mitre_techniques || []).map((id) => ({
        id,
        name: `ATT&CK ${id}`,
        tactics: ["Enterprise ATT&CK"],
        url: `https://attack.mitre.org/techniques/${id.replace(".", "/")}/`,
        source: "explicit",
      }));
  const mitreSection = mitreDetails.length
    ? `
      <section>
        <h3 class="drawer-section-title">MITRE ATT&amp;CK Mapping (${mitreDetails.length})</h3>
        <div class="mitre-grid">
          ${mitreDetails
            .map(
              (m) => `
              <a class="mitre-card" href="${escapeHtml(m.url)}" target="_blank" rel="noopener noreferrer">
                <div class="mitre-card-head">
                  <span class="pill pill-mitre">${escapeHtml(m.id)}</span>
                  <span class="mitre-source-tag">${escapeHtml(mitreSourceLabel[m.source] || m.source || "Mapped")}</span>
                </div>
                <div class="mitre-card-name">${escapeHtml(m.name)}</div>
                <div class="mono-meta">${escapeHtml((m.tactics || []).join(" · "))}</div>
              </a>`
            )
            .join("")}
        </div>
      </section>`
    : "";

  const actorProfiles = cluster.actor_profiles && cluster.actor_profiles.length ? cluster.actor_profiles : [];
  const actorSection = actorProfiles.length
    ? `
      <section>
        <h3 class="drawer-section-title">Threat Actor Intelligence — ETDA Threat Group Cards (${actorProfiles.length})</h3>
        <div class="etda-actor-list">
          ${actorProfiles
            .map((p) => {
              const metaBits = [
                p.country ? `<span>Origin: <strong>${escapeHtml(p.country)}</strong></span>` : "",
                p.motivation ? `<span>Motivation: <strong>${escapeHtml(p.motivation)}</strong></span>` : "",
                p.first_seen ? `<span>Active since: <strong>${escapeHtml(p.first_seen)}</strong></span>` : "",
              ].filter(Boolean);
              const aliasesHtml = (p.aliases || []).length
                ? `<div class="mono-meta">Aliases: ${escapeHtml(p.aliases.slice(0, 6).join(", "))}</div>`
                : "";
              const sectorsHtml = (p.target_sectors || []).length
                ? `<div class="entity-row">${p.target_sectors.slice(0, 6).map((s) => `<span class="pill">${escapeHtml(s)}</span>`).join("")}</div>`
                : "";
              const toolsHtml = (p.tools || []).length
                ? `<div class="mono-meta">Known tools: ${escapeHtml(p.tools.slice(0, 6).join(", "))}</div>`
                : "";
              return `
                <div class="etda-actor-card">
                  <div class="etda-actor-head">
                    <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
                      <span class="pill pill-actor">${escapeHtml(p.name)}</span>
                      <span class="mono-meta">${escapeHtml(p.source || "ETDA Threat Group Cards")}</span>
                    </div>
                    ${p.etda_url ? `<a class="btn btn-secondary btn-sm" href="${escapeHtml(p.etda_url)}" target="_blank" rel="noopener noreferrer">ETDA Card ↗</a>` : ""}
                  </div>
                  ${metaBits.length ? `<div class="etda-actor-meta">${metaBits.join("")}</div>` : ""}
                  ${aliasesHtml}
                  ${p.description ? `<p class="etda-actor-desc">${escapeHtml(p.description)}</p>` : ""}
                  ${sectorsHtml}
                  ${toolsHtml}
                </div>`;
            })
            .join("")}
        </div>
      </section>`
    : "";

  const malwareProfiles = cluster.malware_profiles && cluster.malware_profiles.length ? cluster.malware_profiles : [];
  const malwareSection = malwareProfiles.length
    ? `
      <section>
        <h3 class="drawer-section-title">Malware Families — Malpedia Encyclopedia (${malwareProfiles.length})</h3>
        <div class="etda-actor-list">
          ${malwareProfiles
            .map((m) => {
              const aliasesHtml = (m.aliases || []).length
                ? `<div class="mono-meta">Aliases: ${escapeHtml(m.aliases.slice(0, 6).join(", "))}</div>`
                : "";
              const actorsHtml = (m.actors || []).length
                ? `<div class="entity-row">${m.actors.slice(0, 5).map((a) => `<span class="pill pill-actor">${escapeHtml(a)}</span>`).join("")}</div>`
                : "";
              return `
                <div class="etda-actor-card">
                  <div class="etda-actor-head">
                    <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
                      <span class="pill pill-malware">${escapeHtml(m.common_name)}</span>
                      <span class="pill">${escapeHtml((m.platform || "multi").toUpperCase())}</span>
                      <span class="mono-meta">${escapeHtml(m.source || "Malpedia")}</span>
                    </div>
                    <div style="display:flex;gap:6px;flex-wrap:wrap">
                      ${m.yara_url ? `<a class="btn btn-secondary btn-sm" href="${escapeHtml(m.yara_url)}" target="_blank" rel="noopener noreferrer">YARA ↗</a>` : ""}
                      ${m.malpedia_url ? `<a class="btn btn-secondary btn-sm" href="${escapeHtml(m.malpedia_url)}" target="_blank" rel="noopener noreferrer">Malpedia ↗</a>` : ""}
                    </div>
                  </div>
                  ${aliasesHtml}
                  ${m.description ? `<p class="etda-actor-desc">${escapeHtml(m.description)}</p>` : ""}
                  ${actorsHtml}
                </div>`;
            })
            .join("")}
        </div>
      </section>`
    : "";

  const drawerRelHtml =
    cluster.relevance && cluster.relevance.score > 0
      ? `<div class="drawer-relevance-box">
           <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
             <span class="relevance-badge">Relevance ${Math.round(cluster.relevance.score)}/100</span>
             <strong style="font-size:12.5px">Profile: ${escapeHtml(cluster.relevance.profile_name)}</strong>
           </div>
           <div class="entity-row" style="margin-top:6px">
             ${(cluster.relevance.matched_reasons || []).map((r) => `<span class="pill pill-relevance">${escapeHtml(r)}</span>`).join("")}
           </div>
         </div>`
      : "";

  $("drawer-body").innerHTML = `
    <div>
      <div class="cluster-kicker" style="margin-bottom:8px">
        <span class="vector-tag">${escapeHtml(cluster.primary_attack_vector)}</span>
        ${cluster.has_kev ? `<span class="kev-pill">CISA KEV</span>` : ""}
        ${(cluster.cves || []).length >= 2 ? `<span class="roundup-pill">Multi-CVE Roundup (${cluster.cves.length})</span>` : ""}
      </div>
      <h2 class="drawer-title">${escapeHtml(cluster.title)}</h2>
      ${drawerRelHtml}
      <div class="cluster-meta-line" style="margin:6px 0 10px">
        <span title="${escapeHtml(formatUtcTimestamp(cluster.first_seen))}">First published: <strong>${escapeHtml(formatShortDate(cluster.first_seen))}</strong></span>
        <span>•</span>
        <span title="${escapeHtml(formatUtcTimestamp(cluster.last_seen))}">Last updated: <strong>${escapeHtml(formatShortDate(cluster.last_seen))}</strong> (${relativeTime(cluster.last_seen)})</span>
      </div>
      <p style="margin:0;color:var(--text-secondary)">${escapeHtml(cluster.summary)}</p>
    </div>

    <div class="entity-row">
      ${(cluster.attack_vectors || []).map((v) => `<span class="pill">${escapeHtml(v)}</span>`).join("")}
      ${(cluster.mitre_techniques || []).map((t) => `<span class="pill pill-mitre">${escapeHtml(t)}</span>`).join("")}
      ${(cluster.threat_actors || []).map((a) => `<span class="pill pill-actor">${escapeHtml(a)}</span>`).join("")}
      ${(cluster.malware_families || []).map((mf) => `<span class="pill pill-malware">${escapeHtml(mf)}</span>`).join("")}
      ${(cluster.vendors || []).map((v) => `<span class="pill">${escapeHtml(v)}</span>`).join("")}
    </div>

    <div id="drawer-cql-slot"></div>

    ${cveSection}
    ${mitreSection}
    ${actorSection}
    ${malwareSection}
    <div id="drawer-iocs-slot"></div>

    <section>
      <h3 class="drawer-section-title">Corroborated Source Coverage (${cluster.article_count})</h3>
      <div class="article-list">${articlesHtml}</div>
    </section>
  `;

  $("drawer-backdrop").classList.remove("hidden");
  $("cluster-drawer").classList.remove("hidden");
  loadClusterIocs(clusterId);
}

async function loadClusterIocs(clusterId) {
  const slot = $("drawer-iocs-slot");
  if (!slot) return;
  try {
    const iocs = await apiFetch(`/api/clusters/${clusterId}/iocs`);
    if (state.selectedClusterId !== clusterId || !iocs || !iocs.length) {
      slot.innerHTML = "";
      return;
    }
    slot.innerHTML = `
      <section>
        <h3 class="drawer-section-title">Linked Active IOCs (${iocs.length})</h3>
        <div class="drawer-ioc-list">
          ${iocs
            .slice(0, 20)
            .map(
              (i) => `
              <div class="drawer-ioc-row">
                <div style="min-width:0;flex:1">
                  <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap">
                    <span class="pill pill-cve">${escapeHtml(i.ioc_type.toUpperCase())}</span>
                    <span class="ioc-value-cell" title="${escapeHtml(i.value)}">${escapeHtml(i.value)}</span>
                    ${(i.corroboration_count || 1) > 1 ? `<span class="pill pill-corrob" title="${escapeHtml((i.corroborating_sources || []).join(', '))}">${i.corroboration_count}x</span>` : ""}
                  </div>
                  <div class="mono-meta" style="margin-top:3px">
                    ${i.confidence}% conf · ${formatExpiryCountdown(i.expires_at, i.is_expired)} · ${escapeHtml(i.source_name)}${i.malware_family ? ` · ${escapeHtml(i.malware_family)}` : ""}
                  </div>
                </div>
                <div style="display:flex;gap:6px;align-items:center">
                  ${i.reference_url ? `<a class="btn btn-ghost btn-sm" href="${escapeHtml(i.reference_url)}" target="_blank" rel="noopener noreferrer">Ref ↗</a>` : ""}
                  <button class="btn btn-secondary btn-sm" data-drawer-ioc-copy="${escapeHtml(i.value)}" type="button">Copy</button>
                </div>
              </div>`
            )
            .join("")}
        </div>
      </section>`;
    slot.querySelectorAll("button[data-drawer-ioc-copy]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        await navigator.clipboard.writeText(btn.dataset.drawerIocCopy);
        showBanner("Copied linked IOC to clipboard.");
      });
    });
  } catch {
    slot.innerHTML = "";
  }
}

async function loadClusterCqlHunt(clusterId) {
  const slot = $("drawer-cql-slot");
  if (!slot) return;
  slot.innerHTML = `<div class="cql-hunt-card"><div class="mono-meta">Generating CrowdStrike LogScale CQL hunt package...</div></div>`;
  try {
    const hunt = await apiFetch(`/api/clusters/${clusterId}/hunt-cql`);
    slot.innerHTML = `
      <section class="cql-hunt-card">
        <div class="cql-hunt-head">
          <div>
            <div class="mono-meta" style="color:var(--accent-text)">${escapeHtml(hunt.pyramid_focus)}</div>
            <h3 style="margin:3px 0 0;font-size:14.5px">${escapeHtml(hunt.title)}</h3>
          </div>
          <button id="btn-copy-cql-main" class="btn btn-primary btn-sm" type="button">Copy CQL</button>
        </div>
        <p class="cql-hypothesis">${escapeHtml(hunt.hypothesis)}</p>
        <div class="entity-row" style="margin-bottom:8px">
          ${(hunt.data_sources || []).map((ds) => `<span class="pill pill-mitre">${escapeHtml(ds)}</span>`).join("")}
          ${(hunt.mitre_techniques || []).map((t) => `<span class="pill">${escapeHtml(t)}</span>`).join("")}
        </div>
        <pre class="cql-code">${escapeHtml(hunt.cql_query)}</pre>
        ${
          hunt.ioc_sweep_cql
            ? `<div class="cql-subhead">
                 <span class="mono-meta">Short-Lived Active IOC Sweep (${hunt.active_ioc_count} non-expired IOCs)</span>
                 <button id="btn-copy-cql-ioc" class="btn btn-secondary btn-sm" type="button">Copy IOC Sweep</button>
               </div>
               <pre class="cql-code">${escapeHtml(hunt.ioc_sweep_cql)}</pre>`
            : ""
        }
        ${
          (hunt.tuning_notes || []).length
            ? `<ul class="cql-tuning-list">${hunt.tuning_notes.map((n) => `<li>${escapeHtml(n)}</li>`).join("")}</ul>`
            : ""
        }
      </section>
    `;
    $("btn-copy-cql-main")?.addEventListener("click", async () => {
      await navigator.clipboard.writeText(hunt.cql_query);
      showBanner("Copied behavioral CrowdStrike CQL hunt query to clipboard.");
    });
    $("btn-copy-cql-ioc")?.addEventListener("click", async () => {
      await navigator.clipboard.writeText(hunt.ioc_sweep_cql || "");
      showBanner("Copied active IOC sweep CQL query to clipboard.");
    });
  } catch (err) {
    slot.innerHTML = `<div class="cql-hunt-card"><div class="mono-meta" style="color:var(--crit)">Failed to generate CQL hunt: ${escapeHtml(err.message)}</div></div>`;
  }
}

function closeDrawer() {
  $("drawer-backdrop").classList.add("hidden");
  $("cluster-drawer").classList.add("hidden");
}

/* ---- Source CRUD Modal ---- */

function openSourcesModal() {
  $("sources-modal").classList.remove("hidden");
  loadSources();
  loadScheduler();
}

function renderSchedulerBar() {
  const sc = state.scheduler;
  if (!sc) return;
  const dot = $("scheduler-dot");
  dot.className = `status-dot ${sc.running ? "ok" : ""}`;
  $("scheduler-label").textContent = sc.running
    ? `Background Polling: Active (tick every ${sc.check_interval_seconds}s)`
    : "Background Polling: Paused";
  const parts = [`Due now: ${sc.due_source_count}`];
  if (sc.last_poll_summary) parts.push(sc.last_poll_summary);
  $("scheduler-meta").textContent = parts.join(" · ");
  $("btn-scheduler-toggle").textContent = sc.running ? "Pause Polling" : "Resume Polling";
}

function downloadMispUrl(url, fallbackName) {
  if (window.ASTIC_STATIC_MODE) {
    ensureStaticData().then((data) => {
      const parsed = new URL(url, window.location.href);
      const cid = parsed.searchParams.get("cluster_id");
      const payload = cid && data.misp?.by_cluster?.[cid] ? data.misp.by_cluster[cid] : data.misp?.bundle || {};
      const blob = new Blob([JSON.stringify(payload, null, 2)], { type: "application/json;charset=utf-8" });
      const blobUrl = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = blobUrl;
      a.download = fallbackName;
      a.click();
      URL.revokeObjectURL(blobUrl);
    });
    return;
  }
  const a = document.createElement("a");
  a.href = url;
  a.download = fallbackName;
  a.click();
}

function downloadStixUrl(url, fallbackName) {
  if (window.ASTIC_STATIC_MODE) {
    ensureStaticData().then((data) => {
      const parsed = new URL(url, window.location.href);
      const cid = parsed.searchParams.get("cluster_id");
      const iocsOnly = parsed.searchParams.get("iocs_only") === "true";
      const payload = iocsOnly
        ? data.stix?.iocs_bundle || { type: "bundle", objects: [] }
        : cid && data.stix?.by_cluster?.[cid]
          ? data.stix.by_cluster[cid]
          : data.stix?.bundle || { type: "bundle", objects: [] };
      const blob = new Blob([JSON.stringify(payload, null, 2)], { type: "application/json;charset=utf-8" });
      const blobUrl = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = blobUrl;
      a.download = fallbackName;
      a.click();
      URL.revokeObjectURL(blobUrl);
    });
    return;
  }
  const a = document.createElement("a");
  a.href = url;
  a.download = fallbackName;
  a.click();
}

/* ---- Watchlist Alerts & Rules Modal ---- */

function openAlertsModal() {
  $("alerts-modal").classList.remove("hidden");
  loadAlerts();
}

function closeAlertsModal() {
  $("alerts-modal").classList.add("hidden");
  resetRuleForm();
}

function switchAlertsTab(tab) {
  state.alertsTab = tab;
  document.querySelectorAll(".seg-tab[data-alerts-tab]").forEach((b) =>
    b.classList.toggle("active", b.dataset.alertsTab === tab)
  );
  $("alerts-events-pane").classList.toggle("hidden", tab !== "events");
  $("alerts-rules-pane").classList.toggle("hidden", tab !== "rules");
}

function resetRuleForm() {
  state.editingRuleId = null;
  $("rule-form-title").textContent = "Create Watchlist Rule";
  $("btn-save-rule").textContent = "Add Rule";
  $("btn-cancel-rule-edit").classList.add("hidden");
  $("rule-id").value = "";
  $("rule-name").value = "";
  $("rule-vendors").value = "";
  $("rule-keywords").value = "";
  $("rule-vectors").value = "";
  $("rule-actors").value = "";
  $("rule-min-cvss").value = "";
  $("rule-min-epss").value = "";
  $("rule-min-priority").value = "";
  $("rule-webhook").value = "";
  $("rule-kev-only").checked = false;
  $("rule-enabled").checked = true;
}

function populateRuleForm(rule) {
  state.editingRuleId = rule.id;
  $("rule-form-title").textContent = `Edit Rule #${rule.id}`;
  $("btn-save-rule").textContent = "Save Rule";
  $("btn-cancel-rule-edit").classList.remove("hidden");
  $("rule-id").value = String(rule.id);
  $("rule-name").value = rule.name;
  $("rule-vendors").value = (rule.vendors || []).join(", ");
  $("rule-keywords").value = (rule.keywords || []).join(", ");
  $("rule-vectors").value = (rule.attack_vectors || []).join(", ");
  $("rule-actors").value = (rule.threat_actors || []).join(", ");
  $("rule-min-cvss").value = rule.min_cvss ?? "";
  $("rule-min-epss").value = rule.min_epss ?? "";
  $("rule-min-priority").value = rule.min_priority ?? "";
  $("rule-webhook").value = rule.webhook_url || "";
  $("rule-kev-only").checked = Boolean(rule.kev_only);
  $("rule-enabled").checked = Boolean(rule.enabled);
}

function renderAlertsUI() {
  const unreadCount = state.alertEvents.filter((e) => !e.acknowledged).length;
  $("tab-alerts-count").textContent = String(unreadCount);
  $("tab-rules-count").textContent = String(state.alertRules.length);

  // Events list
  const eventsPane = $("alerts-events-pane");
  if (!state.alertEvents.length) {
    eventsPane.innerHTML = `<div class="empty-state"><h3>No Triggered Watchlist Alerts</h3><p>Add custom watchlist rules or click "Load Starter Rules" to start matching high-signal threats.</p></div>`;
  } else {
    eventsPane.innerHTML = state.alertEvents
      .map((e) => {
        const reasons = (e.matched_reasons || [])
          .map((r) => `<span class="pill">${escapeHtml(r)}</span>`)
          .join("");
        const cves = (e.cves || [])
          .slice(0, 4)
          .map((c) => `<span class="pill pill-cve">${escapeHtml(c)}</span>`)
          .join("");
        return `
          <div class="alert-event-card ${e.acknowledged ? "acked" : ""}">
            <div class="alert-event-body">
              <div class="cluster-kicker">
                <span class="tier-badge ${escapeHtml(e.severity_tier)}">${escapeHtml(e.severity_tier.toUpperCase())} • ${Math.round(e.priority_score)}</span>
                <span class="alert-rule-label">${escapeHtml(e.rule_name)}</span>
                ${e.has_kev ? `<span class="kev-pill">CISA KEV</span>` : ""}
                <span class="muted-text">${relativeTime(e.created_at)}</span>
              </div>
              <div style="font-weight:600;font-size:14px">${escapeHtml(e.cluster_title)}</div>
              <div class="entity-row">${cves}${reasons}</div>
            </div>
            <div class="alert-event-actions">
              ${
                e.cluster_id
                  ? `<button class="btn btn-secondary btn-sm" data-alert-inspect="${e.cluster_id}" type="button">Inspect</button>`
                  : ""
              }
              ${
                !e.acknowledged
                  ? `<button class="btn btn-ghost btn-sm" data-alert-ack="${e.id}" type="button">Ack</button>`
                  : `<span class="mono-meta" style="text-align:center">Acked</span>`
              }
            </div>
          </div>`;
      })
      .join("");

    eventsPane.querySelectorAll("button[data-alert-inspect]").forEach((btn) => {
      btn.addEventListener("click", () => {
        closeAlertsModal();
        openClusterDrawer(Number(btn.dataset.alertInspect));
      });
    });
    eventsPane.querySelectorAll("button[data-alert-ack]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        await apiFetch(`/api/alerts/events/${btn.dataset.alertAck}/ack`, { method: "POST" });
        await loadAll();
      });
    });
  }

  // Rules table
  const rulesWrap = $("rules-table-wrap");
  if (!state.alertRules.length) {
    rulesWrap.innerHTML = `<div style="padding:22px;text-align:center" class="muted-text">No custom watchlist rules yet. Create one on the left or click "Load Starter Rules".</div>`;
  } else {
    rulesWrap.innerHTML = `
      <table class="sources-table">
        <thead>
          <tr>
            <th>Rule</th>
            <th>Criteria</th>
            <th>Hits</th>
            <th style="text-align:right">Actions</th>
          </tr>
        </thead>
        <tbody>
          ${state.alertRules
            .map((r) => {
              const crits = [];
              if (r.kev_only) crits.push("KEV Only");
              if (r.min_cvss != null) crits.push(`CVSS >= ${r.min_cvss}`);
              if (r.min_epss != null) crits.push(`EPSS >= ${Math.round(r.min_epss * 100)}%`);
              if (r.min_priority != null) crits.push(`Score >= ${r.min_priority}`);
              if (r.vendors?.length) crits.push(`Vendors: ${r.vendors.join(", ")}`);
              if (r.keywords?.length) crits.push(`KW: ${r.keywords.join(", ")}`);
              if (r.attack_vectors?.length) crits.push(`Vec: ${r.attack_vectors.join(", ")}`);
              if (r.threat_actors?.length) crits.push(`Actors: ${r.threat_actors.join(", ")}`);
              return `
                <tr style="${r.enabled ? "" : "opacity:0.52"}">
                  <td>
                    <strong>${escapeHtml(r.name)}</strong>
                    ${r.webhook_url ? `<div class="mono-meta">Webhook configured</div>` : ""}
                  </td>
                  <td style="font-size:11.5px;color:var(--text-secondary)">${escapeHtml(crits.join(" · ") || "All clusters")}</td>
                  <td class="mono-meta">${r.trigger_count}</td>
                  <td>
                    <div class="row-actions">
                      <button class="btn btn-ghost btn-sm" data-rule-action="toggle" data-id="${r.id}" type="button">${r.enabled ? "Disable" : "Enable"}</button>
                      <button class="btn btn-secondary btn-sm" data-rule-action="edit" data-id="${r.id}" type="button">Edit</button>
                      <button class="btn btn-danger btn-sm" data-rule-action="delete" data-id="${r.id}" type="button">Remove</button>
                    </div>
                  </td>
                </tr>`;
            })
            .join("")}
        </tbody>
      </table>`;

    rulesWrap.querySelectorAll("button[data-rule-action]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const id = Number(btn.dataset.id);
        const action = btn.dataset.ruleAction;
        const rule = state.alertRules.find((x) => x.id === id);
        if (!rule) return;
        if (action === "edit") {
          populateRuleForm(rule);
        } else if (action === "toggle") {
          await apiFetch(`/api/alerts/rules/${id}`, {
            method: "PUT",
            body: JSON.stringify({ enabled: !rule.enabled }),
          });
          await loadAll();
        } else if (action === "delete") {
          await apiFetch(`/api/alerts/rules/${id}`, { method: "DELETE" });
          if (state.editingRuleId === id) resetRuleForm();
          await loadAll();
          showBanner(`Removed watchlist rule "${rule.name}".`);
        }
      });
    });
  }
}

async function handleRuleSubmit(e) {
  e.preventDefault();
  const splitCsv = (val) =>
    val
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
  const numOrNull = (val) => (val === "" ? null : parseFloat(val));

  const payload = {
    name: $("rule-name").value.trim(),
    vendors: splitCsv($("rule-vendors").value),
    keywords: splitCsv($("rule-keywords").value),
    attack_vectors: splitCsv($("rule-vectors").value),
    threat_actors: splitCsv($("rule-actors").value),
    min_cvss: numOrNull($("rule-min-cvss").value),
    min_epss: numOrNull($("rule-min-epss").value),
    min_priority: numOrNull($("rule-min-priority").value),
    webhook_url: $("rule-webhook").value.trim() || null,
    kev_only: $("rule-kev-only").checked,
    enabled: $("rule-enabled").checked,
  };

  try {
    if (state.editingRuleId) {
      await apiFetch(`/api/alerts/rules/${state.editingRuleId}`, {
        method: "PUT",
        body: JSON.stringify(payload),
      });
      showBanner(`Updated watchlist rule "${payload.name}".`);
    } else {
      await apiFetch("/api/alerts/rules", {
        method: "POST",
        body: JSON.stringify(payload),
      });
      showBanner(`Created watchlist rule "${payload.name}" and evaluated clusters.`);
    }
    resetRuleForm();
    await loadAll();
  } catch (err) {
    showBanner(err.message, true);
  }
}

function closeSourcesModal() {
  $("sources-modal").classList.add("hidden");
  resetSourceForm();
}

function toggleTaxiiAuthFields() {
  const ft = $("src-feed-type")?.value || "";
  const wrap = $("src-taxii-auth-fields");
  if (!wrap) return;
  const show = ft === "taxii2" || ft === "stix2_json";
  wrap.classList.toggle("hidden", !show);
}

function resetSourceForm() {
  state.editingSourceId = null;
  $("source-form-title").textContent = "Add New Source";
  $("btn-save-source").textContent = "Add Source";
  $("btn-cancel-edit").classList.add("hidden");
  $("src-id").value = "";
  $("src-name").value = "";
  $("src-url").value = "";
  $("src-category").value = "news";
  $("src-feed-type").value = "rss";
  $("src-weight").value = "1.1";
  $("src-interval").value = "60";
  $("src-tags").value = "";
  $("src-enabled").checked = true;
  if ($("src-taxii-collection")) $("src-taxii-collection").value = "";
  if ($("src-auth-header")) $("src-auth-header").value = "";
  if ($("src-auth-secret")) $("src-auth-secret").value = "";
  if ($("src-auth-status")) $("src-auth-status").textContent = "";
  toggleTaxiiAuthFields();
  $("feed-test-result").textContent = "";
  $("feed-test-result").className = "helper-text";
}

function populateSourceForm(src) {
  state.editingSourceId = src.id;
  $("source-form-title").textContent = `Edit Source #${src.id}`;
  $("btn-save-source").textContent = "Save Changes";
  $("btn-cancel-edit").classList.remove("hidden");
  $("src-id").value = String(src.id);
  $("src-name").value = src.name;
  $("src-url").value = src.url;
  $("src-category").value = src.category;
  $("src-feed-type").value = src.feed_type;
  $("src-weight").value = String(src.trust_weight);
  $("src-interval").value = String(src.poll_interval_minutes);
  $("src-tags").value = (src.tags || []).join(", ");
  $("src-enabled").checked = Boolean(src.enabled);
  if ($("src-taxii-collection")) $("src-taxii-collection").value = src.taxii_collection_id || "";
  if ($("src-auth-header")) $("src-auth-header").value = src.auth_header_name || "";
  // Never prefill stored secrets
  if ($("src-auth-secret")) $("src-auth-secret").value = "";
  if ($("src-auth-status")) {
    $("src-auth-status").textContent = src.has_auth
      ? "Encrypted credential stored (leave blank to keep)"
      : "";
    $("src-auth-status").className = src.has_auth ? "helper-text ok" : "helper-text";
  }
  toggleTaxiiAuthFields();
}

function renderSourcesTable() {
  const wrap = $("sources-table-wrap");
  const summaryEl = $("sources-quality-summary");
  if (summaryEl) {
    const gc = { A: 0, B: 0, C: 0, D: 0, F: 0 };
    let unhealthy = 0;
    let stale = 0;
    for (const s of state.sources || []) {
      const q = s.quality;
      if (!q) continue;
      gc[q.grade] = (gc[q.grade] || 0) + 1;
      if (q.grade === "F" || (q.consecutive_failures || 0) >= 3 || q.freshness_status === "failing") unhealthy += 1;
      if (q.freshness_status === "stale") stale += 1;
    }
    summaryEl.innerHTML = `
      <span class="mono-meta" style="font-weight:600">Feed Quality (tiq-test):</span>
      ${["A", "B", "C", "D", "F"]
        .map((g) => `<span class="grade-pill grade-${g}" title="${gc[g]} source(s) graded ${g}">${g}: ${gc[g]}</span>`)
        .join("")}
      ${unhealthy ? `<span class="pill pill-abuse-high">${unhealthy} failing</span>` : ""}
      ${stale ? `<span class="pill pill-abuse-med">${stale} stale</span>` : ""}
    `;
  }

  const filterText = ($("sources-filter-input")?.value || "").trim().toLowerCase();
  const filtered = state.sources.filter((s) => {
    if (!filterText) return true;
    return (
      s.name.toLowerCase().includes(filterText) ||
      s.url.toLowerCase().includes(filterText) ||
      s.category.toLowerCase().includes(filterText) ||
      (CATEGORY_LABELS[s.category] || "").toLowerCase().includes(filterText)
    );
  });

  if (!filtered.length) {
    wrap.innerHTML = `<div style="padding:20px;text-align:center" class="muted-text">No sources match your filter.</div>`;
    return;
  }

  wrap.innerHTML = `
    <table class="sources-table">
      <thead>
        <tr>
          <th>Source</th>
          <th>Category</th>
          <th>Quality</th>
          <th>Weight</th>
          <th>Items</th>
          <th style="text-align:right">Actions</th>
        </tr>
      </thead>
      <tbody>
        ${filtered
          .map((s) => {
            const dotClass = s.last_status === "ok" ? "ok" : s.last_status === "error" ? "error" : "";
            const statusTitle = s.last_error ? `Error: ${s.last_error}` : s.last_fetched_at ? `Synced ${relativeTime(s.last_fetched_at)}` : "Not fetched yet";
            const safeUrl = /^https?:\/\//i.test(String(s.url || "").trim()) ? String(s.url).trim() : "";
            const urlHtml = safeUrl
              ? `<a class="source-url-cell source-url-link" href="${escapeHtml(safeUrl)}" target="_blank" rel="noopener noreferrer" title="Open feed: ${escapeHtml(safeUrl)}">${escapeHtml(safeUrl)}</a>`
              : `<div class="source-url-cell" title="${escapeHtml(s.url)}">${escapeHtml(s.url)}</div>`;
            const q = s.quality;
            const qTip = q
              ? [
                  `Score: ${q.score}/100 (Grade ${q.grade})`,
                  `Reliability: ${q.reliability_pct}%`,
                  `Corroboration: ${Math.round((q.corroboration_rate || 0) * 100)}%`,
                  `Noise dropped: ${Math.round((q.noise_ratio || 0) * 100)}%`,
                  ...(q.notes || []),
                ].join(" | ")
              : "No telemetry yet";
            const qHtml = q
              ? `<div title="${escapeHtml(qTip)}" style="display:flex;align-items:center;gap:5px;flex-wrap:wrap">
                   <span class="grade-pill grade-${escapeHtml(q.grade)}">${escapeHtml(q.grade)}</span>
                   <span class="mono-meta" style="font-size:10.5px">${escapeHtml(q.freshness_status || "—")}</span>
                 </div>`
              : `<span class="mono-meta">—</span>`;
            const authBadge = s.has_auth ? `<span class="pill" style="font-size:10px;padding:1px 5px" title="Encrypted auth credential stored">AUTH</span>` : "";
            return `
              <tr style="${s.enabled ? "" : "opacity:0.52"}">
                <td>
                  <div title="${escapeHtml(statusTitle)}" style="display:flex;align-items:center;gap:5px;flex-wrap:wrap">
                    <span class="status-dot ${dotClass}"></span>
                    <strong>${escapeHtml(s.name)}</strong>
                    ${authBadge}
                  </div>
                  ${urlHtml}
                </td>
                <td>${escapeHtml(CATEGORY_LABELS[s.category] || s.category)}</td>
                <td>${qHtml}</td>
                <td class="mono-meta">${Number(s.trust_weight).toFixed(2)}</td>
                <td class="mono-meta">${s.article_count}</td>
                <td>
                  <div class="row-actions">
                    <button class="btn btn-ghost btn-sm" data-action="toggle" data-id="${s.id}" type="button">${s.enabled ? "Disable" : "Enable"}</button>
                    <button class="btn btn-secondary btn-sm" data-action="edit" data-id="${s.id}" type="button">Edit</button>
                    <button class="btn btn-danger btn-sm" data-action="delete" data-id="${s.id}" type="button">Remove</button>
                  </div>
                </td>
              </tr>`;
          })
          .join("")}
      </tbody>
    </table>`;

  wrap.querySelectorAll("button[data-action]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const id = Number(btn.dataset.id);
      const action = btn.dataset.action;
      const src = state.sources.find((x) => x.id === id);
      if (!src) return;

      if (action === "edit") {
        populateSourceForm(src);
      } else if (action === "toggle") {
        await apiFetch(`/api/sources/${id}`, {
          method: "PUT",
          body: JSON.stringify({ enabled: !src.enabled }),
        });
        await loadAll();
        showBanner(`${src.enabled ? "Disabled" : "Enabled"} source "${src.name}".`);
      } else if (action === "delete") {
        await apiFetch(`/api/sources/${id}`, { method: "DELETE" });
        if (state.editingSourceId === id) resetSourceForm();
        await loadAll();
        showBanner(`Removed source "${src.name}".`);
      }
    });
  });
}

async function handleSourceSubmit(e) {
  e.preventDefault();
  const feedType = $("src-feed-type").value;
  const payload = {
    name: $("src-name").value.trim(),
    url: $("src-url").value.trim(),
    category: $("src-category").value,
    feed_type: feedType,
    trust_weight: parseFloat($("src-weight").value) || 1.0,
    poll_interval_minutes: parseInt($("src-interval").value, 10) || 60,
    tags: $("src-tags")
      .value.split(",")
      .map((t) => t.trim())
      .filter(Boolean),
    enabled: $("src-enabled").checked,
  };
  if (feedType === "taxii2" || feedType === "stix2_json") {
    const colId = ($("src-taxii-collection")?.value || "").trim();
    const hdrName = ($("src-auth-header")?.value || "").trim();
    const secretVal = $("src-auth-secret")?.value || "";
    payload.taxii_collection_id = colId || null;
    payload.auth_header_name = hdrName || null;
    // Only send auth_secret when explicitly entered so editing keeps stored secret
    if (secretVal.trim()) {
      payload.auth_secret = secretVal.trim();
    }
  }

  try {
    if (state.editingSourceId) {
      await apiFetch(`/api/sources/${state.editingSourceId}`, {
        method: "PUT",
        body: JSON.stringify(payload),
      });
      showBanner(`Updated source "${payload.name}".`);
    } else {
      await apiFetch("/api/sources", {
        method: "POST",
        body: JSON.stringify(payload),
      });
      showBanner(`Added source "${payload.name}".`);
    }
    resetSourceForm();
    await loadAll();
  } catch (err) {
    showBanner(err.message, true);
  }
}

async function handleTestFeed() {
  const url = $("src-url").value.trim();
  const feed_type = $("src-feed-type").value;
  const out = $("feed-test-result");
  if (!url) {
    out.textContent = "Enter a feed URL first.";
    out.className = "helper-text err";
    return;
  }
  const reqBody = { url, feed_type };
  if (feed_type === "taxii2" || feed_type === "stix2_json") {
    const colId = ($("src-taxii-collection")?.value || "").trim();
    const hdrName = ($("src-auth-header")?.value || "").trim();
    const secretVal = ($("src-auth-secret")?.value || "").trim();
    if (colId) reqBody.taxii_collection_id = colId;
    if (hdrName) reqBody.auth_header_name = hdrName;
    if (secretVal) reqBody.auth_secret = secretVal;
  }
  out.textContent = "Testing feed...";
  out.className = "helper-text";
  try {
    const res = await apiFetch("/api/sources/test", {
      method: "POST",
      body: JSON.stringify(reqBody),
    });
    if (res.ok) {
      out.textContent = `OK: "${res.title || "Feed"}" (${res.entry_count} entries parsed)`;
      out.className = "helper-text ok";
      if (!$("src-name").value.trim() && res.title) {
        $("src-name").value = res.title;
      }
    } else {
      out.textContent = `Feed check failed: ${res.error}`;
      out.className = "helper-text err";
    }
  } catch (err) {
    out.textContent = `Feed check failed: ${err.message}`;
    out.className = "helper-text err";
  }
}

/* ---- Ingest, Demo Seed, Briefing ---- */

async function handleIngest() {
  const btn = $("btn-ingest");
  btn.disabled = true;
  btn.textContent = "Syncing...";
  try {
    const res = await apiFetch("/api/ingest", { method: "POST", body: JSON.stringify({}) });
    await loadAll();
    const failedNote = res.sources_failed ? ` (${res.sources_failed} unreachable)` : "";
    showBanner(
      `Sync complete in ${res.duration_seconds}s: ${res.sources_succeeded}/${res.sources_processed} feeds ok${failedNote}, ${res.new_articles} new items, ${res.cves_enriched} CVEs enriched, ${res.clusters_built} clusters.`,
      res.sources_succeeded === 0 && res.sources_failed > 0
    );
  } catch (err) {
    showBanner(`Ingestion error: ${err.message}`, true);
  } finally {
    btn.disabled = false;
    btn.textContent = "Refresh Feeds";
  }
}

async function handleSeedDemo() {
  try {
    const res = await apiFetch("/api/demo/seed", { method: "POST" });
    await loadAll();
    showBanner(
      `Loaded sample CTI intelligence: ${res.articles_seeded} new items, ${res.cves_seeded} enriched CVEs, ${res.clusters_built} correlated clusters.`
    );
  } catch (err) {
    showBanner(`Failed to seed sample data: ${err.message}`, true);
  }
}

function fmtDelta(n) {
  if (n > 0) return `+${n}`;
  return String(n);
}

function renderDigestAnalytics(analytics) {
  const panel = $("digest-analytics-panel");
  if (!analytics) {
    panel.innerHTML = "";
    return;
  }
  $("digest-subtitle").textContent = analytics.subtitle || "";

  const deltaClass = (n) => (n > 0 ? "delta-up" : n < 0 ? "delta-down" : "delta-flat");
  const maxVec = Math.max(1, ...(analytics.trending_vectors || []).map((v) => v.current_count));

  const vectorsHtml = (analytics.trending_vectors || []).length
    ? analytics.trending_vectors
        .slice(0, 5)
        .map((v) => {
          const pct = Math.round((v.current_count / maxVec) * 100);
          return `
            <div class="trend-bar-row">
              <span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${escapeHtml(v.name)}">${escapeHtml(v.name)}</span>
              <div class="trend-bar-track"><div class="trend-bar-fill" style="width:${pct}%"></div></div>
              <span class="trend-pill ${escapeHtml(v.direction)}">${v.current_count} · ${escapeHtml(v.direction.toUpperCase())} ${fmtDelta(v.delta)}</span>
            </div>`;
        })
        .join("")
    : `<div class="muted-text" style="font-size:12px">No attack vector activity in this window.</div>`;

  const highlightsHtml = (analytics.highlights || []).length
    ? `<ul class="digest-highlights">${analytics.highlights
        .slice(0, 4)
        .map((h) => `<li>${escapeHtml(h)}</li>`)
        .join("")}</ul>`
    : "";

  const vendorPills = (analytics.trending_vendors || [])
    .slice(0, 5)
    .map((v) => `<span class="pill">${escapeHtml(v.name)} (${v.current_count})</span>`)
    .join("");
  const actorPills = (analytics.trending_actors || [])
    .slice(0, 4)
    .map((a) => `<span class="pill pill-actor">${escapeHtml(a.name)} (${a.current_count})</span>`)
    .join("");

  const unhealthy = analytics.unhealthy_sources || [];
  const stale = analytics.stale_sources || [];
  const healthWatchHtml =
    unhealthy.length || stale.length
      ? `
        <div class="digest-health-strip ${unhealthy.length ? "has-failing" : ""}">
          <strong>Feed Health &amp; Staleness Watch:</strong>
          <span class="mono-meta">
            ${unhealthy.length ? `${unhealthy.length} failing` : ""}${unhealthy.length && stale.length ? " · " : ""}${stale.length ? `${stale.length} stale` : ""}
          </span>
          <div class="digest-health-items">
            ${unhealthy
              .slice(0, 6)
              .map(
                (s) =>
                  `<span class="grade-pill grade-${escapeHtml(s.grade || "F")}" title="${escapeHtml(s.error || `${s.consecutive_failures || 0} consecutive failures`)}">${escapeHtml(s.grade || "F")} · ${escapeHtml(s.name)}</span>`
              )
              .join("")}
            ${stale
              .slice(0, 6)
              .map(
                (s) =>
                  `<span class="pill pill-abuse-med" title="${escapeHtml(s.last_new_item_at ? `No new items since ${s.last_new_item_at.slice(0, 10)}` : "No recent items")}">${escapeHtml(s.name)} (${escapeHtml(s.freshness || s.freshness_status || "stale")})</span>`
              )
              .join("")}
          </div>
        </div>`
      : "";

  panel.innerHTML = `
    <div class="digest-kpi-col">
      <div class="digest-kpi-grid">
        <div class="digest-kpi-card">
          <span class="metric-label">Clusters</span>
          <span class="digest-kpi-val">${analytics.current_clusters}</span>
          <span class="digest-kpi-delta ${deltaClass(analytics.cluster_delta)}">${fmtDelta(analytics.cluster_delta)} vs prior</span>
        </div>
        <div class="digest-kpi-card">
          <span class="metric-label">Critical</span>
          <span class="digest-kpi-val" style="color:var(--crit)">${analytics.current_critical}</span>
          <span class="digest-kpi-delta ${deltaClass(analytics.critical_delta)}">${fmtDelta(analytics.critical_delta)} vs prior</span>
        </div>
        <div class="digest-kpi-card">
          <span class="metric-label">CISA KEV</span>
          <span class="digest-kpi-val" style="color:var(--high)">${analytics.current_kev}</span>
          <span class="digest-kpi-delta ${deltaClass(analytics.kev_delta)}">${fmtDelta(analytics.kev_delta)} vs prior</span>
        </div>
        <div class="digest-kpi-card">
          <span class="metric-label">Articles</span>
          <span class="digest-kpi-val">${analytics.current_articles}</span>
          <span class="digest-kpi-delta ${deltaClass(analytics.article_delta)}">${fmtDelta(analytics.article_delta)} vs prior</span>
        </div>
      </div>
      ${highlightsHtml}
    </div>

    <div class="trend-panel">
      <h3 class="trend-panel-title">Attack Vector Momentum (vs prior ${analytics.window_hours}h)</h3>
      ${vectorsHtml}
      ${
        vendorPills || actorPills
          ? `<div class="entity-row" style="margin-top:4px">${actorPills}${vendorPills}</div>`
          : ""
      }
    </div>
    ${healthWatchHtml}
  `;
}

async function generateBriefingNow() {
  const cadence = state.digestCadence || "trend_3d";
  const view = $("brief-view").value;
  const apiFormat = view === "email_preview" ? "html" : view;
  const params = new URLSearchParams({
    format: apiFormat,
    min_score: String(parseFloat($("brief-min-score").value) || 0),
    kev_only: $("brief-kev-only").checked ? "true" : "false",
    limit: "20",
  });

  $("briefing-output").textContent = "Generating digest...";
  try {
    const res = await apiFetch(`/api/digests/${cadence}?${params.toString()}`);
    state.lastBriefing = { ...res, view };
    renderDigestAnalytics(res.analytics);

    const preEl = $("briefing-output");
    const iframeEl = $("briefing-html-preview");
    if (view === "email_preview") {
      preEl.classList.add("hidden");
      iframeEl.classList.remove("hidden");
      iframeEl.srcdoc = res.html_content || res.content;
    } else {
      iframeEl.classList.add("hidden");
      preEl.classList.remove("hidden");
      preEl.textContent = res.content;
    }
  } catch (err) {
    $("briefing-html-preview").classList.add("hidden");
    $("briefing-output").classList.remove("hidden");
    $("briefing-output").textContent = `Error: ${err.message}`;
  }
}

function getCurrentTheme() {
  const attr = document.documentElement.getAttribute("data-theme");
  if (attr === "light" || attr === "dark") return attr;
  try {
    const saved = localStorage.getItem("astic_theme");
    if (saved === "light" || saved === "dark") return saved;
  } catch {
    // ignore storage errors
  }
  return "dark";
}

function applyTheme(theme, persist = true) {
  const next = theme === "light" ? "light" : "dark";
  document.documentElement.setAttribute("data-theme", next);
  if (persist) {
    try {
      localStorage.setItem("astic_theme", next);
    } catch {
      // ignore storage errors
    }
  }
  const label = next === "dark" ? "Switch to Light Mode" : "Switch to Dark Mode";
  document.querySelectorAll("[data-theme-toggle]").forEach((btn) => {
    btn.setAttribute("aria-label", label);
    btn.setAttribute("title", label);
    btn.setAttribute("aria-pressed", String(next === "dark"));
  });
}

function initThemeToggle() {
  applyTheme(getCurrentTheme(), false);
  document.querySelectorAll("[data-theme-toggle]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const next = getCurrentTheme() === "dark" ? "light" : "dark";
      applyTheme(next, true);
    });
  });
}

function closeMobileMenu() {
  const topbar = $("topbar");
  const menuBtn = $("btn-mobile-menu");
  if (topbar) topbar.classList.remove("mobile-menu-open");
  if (menuBtn) menuBtn.setAttribute("aria-expanded", "false");
}

function updateMobileFiltersBadge() {
  const badge = $("mobile-filters-badge");
  if (!badge) return;
  const f = state.filters;
  let activeCount = 0;
  if (f.category) activeCount += 1;
  if (f.attack_vector) activeCount += 1;
  if (f.kev_only) activeCount += 1;
  if (f.min_cvss) activeCount += 1;
  if (f.min_epss) activeCount += 1;
  if (f.exploit_maturity) activeCount += 1;
  badge.textContent = String(activeCount);
  badge.classList.toggle("hidden", activeCount === 0);
}

function initMobileNavigation() {
  const topbar = $("topbar");
  const menuBtn = $("btn-mobile-menu");
  const actions = $("topbar-actions");
  if (topbar && menuBtn && actions) {
    menuBtn.addEventListener("click", (e) => {
      e.stopPropagation();
      const open = topbar.classList.toggle("mobile-menu-open");
      menuBtn.setAttribute("aria-expanded", String(open));
    });
    actions.addEventListener("click", (e) => {
      if (e.target.closest("button")) {
        closeMobileMenu();
      }
    });
    document.addEventListener("click", (e) => {
      if (topbar.classList.contains("mobile-menu-open") && !topbar.contains(e.target)) {
        closeMobileMenu();
      }
    });
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") closeMobileMenu();
    });
  }

  const filtersBtn = $("btn-mobile-filters");
  const sidebar = $("sidebar");
  if (filtersBtn && sidebar) {
    filtersBtn.addEventListener("click", () => {
      const open = sidebar.classList.toggle("filters-open");
      filtersBtn.setAttribute("aria-expanded", String(open));
    });
  }
  updateMobileFiltersBadge();
}

function wireEvents() {
  initThemeToggle();
  initMobileNavigation();
  let searchTimer = null;
  $("search-input").addEventListener("input", (e) => {
    clearTimeout(searchTimer);
    searchTimer = setTimeout(() => {
      state.filters.search = e.target.value;
      loadClusters();
    }, 180);
  });

  $("filter-kev").addEventListener("change", (e) => {
    state.filters.kev_only = e.target.checked;
    loadClusters();
  });
  $("filter-cvss").addEventListener("change", (e) => {
    state.filters.min_cvss = e.target.value;
    loadClusters();
  });
  $("filter-epss").addEventListener("change", (e) => {
    state.filters.min_epss = e.target.value;
    loadClusters();
  });
  $("filter-maturity").addEventListener("change", (e) => {
    state.filters.exploit_maturity = e.target.value;
    loadClusters();
  });
  $("sort-select").addEventListener("change", (e) => {
    state.filters.sort = e.target.value;
    loadClusters();
  });

  $("profile-select")?.addEventListener("change", (e) => {
    state.activeProfileId = e.target.value;
    try {
      localStorage.setItem(ACTIVE_PROFILE_KEY, state.activeProfileId);
    } catch {
      // ignore storage errors
    }
    syncProfileBarState();
    loadClusters();
  });

  $("filter-relevant-only")?.addEventListener("change", (e) => {
    state.filters.relevant_only = e.target.checked;
    loadClusters();
  });

  $("btn-clear-filters").addEventListener("click", () => {
    state.filters = {
      search: "",
      category: "",
      attack_vector: "",
      kev_only: false,
      relevant_only: false,
      min_cvss: "",
      min_epss: "",
      exploit_maturity: "",
      sort: "priority",
    };
    $("search-input").value = "";
    $("filter-kev").checked = false;
    if ($("filter-relevant-only")) $("filter-relevant-only").checked = false;
    $("filter-cvss").value = "";
    $("filter-epss").value = "";
    $("filter-maturity").value = "";
    $("sort-select").value = "priority";
    renderSidebarFilters();
    loadClusters();
  });

  $("btn-ingest").addEventListener("click", handleIngest);
  $("btn-seed-demo").addEventListener("click", handleSeedDemo);
  $("btn-sources").addEventListener("click", openSourcesModal);
  $("btn-close-sources").addEventListener("click", closeSourcesModal);
  $("btn-cancel-edit").addEventListener("click", resetSourceForm);
  $("source-form").addEventListener("submit", handleSourceSubmit);
  $("btn-test-feed").addEventListener("click", handleTestFeed);
  $("sources-filter-input").addEventListener("input", renderSourcesTable);
  $("btn-reset-defaults").addEventListener("click", async () => {
    const res = await apiFetch("/api/sources/reset-defaults", { method: "POST" });
    await loadAll();
    showBanner(`Restored ${res.added} missing default feeds.`);
  });

  // ---- Integrations & API Keys Modal ----
  $("btn-integrations")?.addEventListener("click", openIntegrationsModal);
  $("btn-close-integrations")?.addEventListener("click", () => $("integrations-modal").classList.add("hidden"));

  // ---- Multi-Client Organization Profiles Modal ----
  $("btn-profiles")?.addEventListener("click", openProfilesModal);
  $("btn-close-profiles")?.addEventListener("click", () => $("profiles-modal").classList.add("hidden"));
  $("profile-form")?.addEventListener("submit", handleProfileSubmit);
  $("btn-cancel-profile-edit")?.addEventListener("click", resetProfileForm);
  $("btn-export-profiles")?.addEventListener("click", handleExportProfiles);
  $("profiles-import-file")?.addEventListener("change", handleImportProfiles);

  state.digestCadence = "trend_3d";
  document.querySelectorAll(".seg-tab[data-cadence]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.digestCadence = btn.dataset.cadence;
      document.querySelectorAll(".seg-tab[data-cadence]").forEach((b) =>
        b.classList.toggle("active", b === btn)
      );
      generateBriefingNow();
    });
  });

  $("btn-briefing").addEventListener("click", () => {
    $("briefing-modal").classList.remove("hidden");
    generateBriefingNow();
  });
  $("btn-close-briefing").addEventListener("click", () => $("briefing-modal").classList.add("hidden"));
  $("brief-view").addEventListener("change", generateBriefingNow);
  $("brief-min-score").addEventListener("change", generateBriefingNow);
  $("brief-kev-only").addEventListener("change", generateBriefingNow);

  $("btn-copy-briefing").addEventListener("click", async () => {
    if (!state.lastBriefing) return;
    const text =
      state.lastBriefing.view === "email_preview"
        ? state.lastBriefing.html_content || state.lastBriefing.content
        : state.lastBriefing.content;
    await navigator.clipboard.writeText(text);
    showBanner(`Copied ${state.lastBriefing.title} (${state.lastBriefing.view}) to clipboard.`);
  });
  $("btn-download-briefing").addEventListener("click", () => {
    if (!state.lastBriefing) return;
    const view = state.lastBriefing.view;
    const ext = view === "json" ? "json" : view === "markdown" ? "md" : "html";
    const text =
      view === "email_preview"
        ? state.lastBriefing.html_content || state.lastBriefing.content
        : state.lastBriefing.content;
    const blob = new Blob([text], { type: "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `astic-${state.lastBriefing.cadence}-${new Date().toISOString().slice(0, 10)}.${ext}`;
    a.click();
    URL.revokeObjectURL(url);
  });

  $("btn-download-misp").addEventListener("click", () => {
    const cadenceHours = { daily: 24, trend_3d: 72, weekly: 168 };
    const hours = cadenceHours[state.digestCadence] || 72;
    const minScore = parseFloat($("brief-min-score").value) || 0;
    const kevOnly = $("brief-kev-only").checked ? "true" : "false";
    downloadMispUrl(
      `/api/export/misp?hours=${hours}&min_score=${minScore}&kev_only=${kevOnly}&download=true`,
      `astic-misp-${state.digestCadence}.json`
    );
    showBanner(`Downloading MISP 2.4+ JSON bundle (${state.digestCadence}).`);
  });

  $("btn-download-stix")?.addEventListener("click", () => {
    const cadence = state.digestCadence || "trend_3d";
    const minScore = parseFloat($("brief-min-score").value) || 0;
    const kevOnly = $("brief-kev-only").checked ? "true" : "false";
    downloadStixUrl(
      `/api/export/stix?cadence=${encodeURIComponent(cadence)}&min_score=${minScore}&kev_only=${kevOnly}&download=true`,
      `astic-stix2-${cadence}.json`
    );
    showBanner(`Downloading STIX 2.1 JSON bundle (${cadence}).`);
  });

  $("src-feed-type")?.addEventListener("change", toggleTaxiiAuthFields);

  $("btn-drawer-cql").addEventListener("click", () => {
    if (!state.selectedClusterId) return;
    loadClusterCqlHunt(state.selectedClusterId);
  });

  $("btn-drawer-misp").addEventListener("click", () => {
    if (!state.selectedClusterId) return;
    downloadMispUrl(
      `/api/export/misp?cluster_id=${state.selectedClusterId}&download=true`,
      `astic-misp-cluster-${state.selectedClusterId}.json`
    );
    showBanner(`Exported cluster #${state.selectedClusterId} as MISP Event JSON.`);
  });

  $("btn-drawer-stix")?.addEventListener("click", () => {
    if (!state.selectedClusterId) return;
    downloadStixUrl(
      `/api/export/stix?cluster_id=${state.selectedClusterId}&download=true`,
      `astic-stix2-cluster-${state.selectedClusterId}.json`
    );
    showBanner(`Exported cluster #${state.selectedClusterId} as STIX 2.1 Bundle.`);
  });

  // ---- Adversary Activity Modal ----
  $("btn-adversary").addEventListener("click", openAdversaryModal);
  $("btn-close-adversary").addEventListener("click", () => $("adversary-modal").classList.add("hidden"));
  document.querySelectorAll(".seg-tab[data-adv-tab]").forEach((btn) => {
    btn.addEventListener("click", () => switchAdversaryTab(btn.dataset.advTab));
  });
  $("org-profile-form").addEventListener("submit", handleSaveOrgProfile);
  $("ransom-search").addEventListener("input", loadRansomwareVictims);
  $("ransom-profile-only").addEventListener("change", loadRansomwareVictims);
  $("exposure-form").addEventListener("submit", handleCreateExposure);
  $("btn-check-hudsonrock").addEventListener("click", handleHudsonRockCheck);
  $("malware-search")?.addEventListener("input", loadMalwareFamilies);
  $("malware-platform")?.addEventListener("change", loadMalwareFamilies);
  $("malware-active-only")?.addEventListener("change", loadMalwareFamilies);

  // ---- Expiring IOCs Modal ----
  $("btn-iocs").addEventListener("click", openIocsModal);
  $("btn-close-iocs").addEventListener("click", () => $("iocs-modal").classList.add("hidden"));
  $("ioc-form").addEventListener("submit", handleCreateIoc);
  $("ioc-search").addEventListener("input", loadIocs);
  $("ioc-type-filter").addEventListener("change", loadIocs);
  $("ioc-show-expired").addEventListener("change", loadIocs);
  $("btn-export-iocs-stix")?.addEventListener("click", () => {
    downloadStixUrl("/api/export/stix?iocs_only=true&download=true", "astic-stix2-iocs.json");
    showBanner("Downloading active IOCs as STIX 2.1 Bundle.");
  });
  $("ioc-stix-import-file")?.addEventListener("change", handleImportStix);
  $("btn-enrich-iocs")?.addEventListener("click", handleEnrichIocs);

  // ---- CISA KEV Catalog Modal ----
  $("btn-kev-catalog")?.addEventListener("click", openKevModal);
  $("chip-kev-catalog")?.addEventListener("click", openKevModal);
  $("chip-kev-catalog")?.addEventListener("keydown", (e) => {
    if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      openKevModal();
    }
  });
  $("btn-close-kev")?.addEventListener("click", () => $("kev-modal").classList.add("hidden"));
  $("kev-search")?.addEventListener("input", renderKevCatalog);
  $("kev-sort")?.addEventListener("change", loadKevCatalog);
  $("kev-ransomware-only")?.addEventListener("change", renderKevCatalog);

  $("btn-scheduler-toggle").addEventListener("click", async () => {
    const endpoint = state.scheduler?.running ? "/api/scheduler/stop" : "/api/scheduler/start";
    state.scheduler = await apiFetch(endpoint, { method: "POST" });
    renderSchedulerBar();
    showBanner(
      state.scheduler.running ? "Background polling resumed." : "Background polling paused."
    );
  });

  $("btn-scheduler-run").addEventListener("click", async () => {
    const btn = $("btn-scheduler-run");
    btn.disabled = true;
    btn.textContent = "Polling...";
    try {
      const res = await apiFetch("/api/scheduler/run-due", { method: "POST" });
      await Promise.all([loadAll(), loadScheduler()]);
      showBanner(res.summary || "Scheduled poll finished.");
    } catch (err) {
      showBanner(err.message, true);
    } finally {
      btn.disabled = false;
      btn.textContent = "Poll Due Feeds";
    }
  });

  $("btn-alerts").addEventListener("click", openAlertsModal);
  $("btn-close-alerts").addEventListener("click", closeAlertsModal);
  $("btn-cancel-rule-edit").addEventListener("click", resetRuleForm);
  $("rule-form").addEventListener("submit", handleRuleSubmit);
  document.querySelectorAll(".seg-tab[data-alerts-tab]").forEach((btn) => {
    btn.addEventListener("click", () => switchAlertsTab(btn.dataset.alertsTab));
  });
  $("btn-eval-rules").addEventListener("click", async () => {
    const res = await apiFetch("/api/alerts/evaluate", {
      method: "POST",
      body: JSON.stringify({ notify: false }),
    });
    await loadAll();
    showBanner(`Evaluated ${res.rules_evaluated} rule(s): ${res.new_alerts} new alert(s).`);
  });
  $("btn-ack-all").addEventListener("click", async () => {
    const res = await apiFetch("/api/alerts/events/ack-all", { method: "POST" });
    await loadAll();
    showBanner(`Acknowledged ${res.acknowledged_count} alert(s).`);
  });
  $("btn-seed-rules").addEventListener("click", async () => {
    const res = await apiFetch("/api/alerts/rules/seed-starters", { method: "POST" });
    await loadAll();
    showBanner(`Added ${res.rules_added} starter rule(s); ${res.new_alerts} new alert(s).`);
  });

  /* ---- Auth Screen & Security Center Event Wiring ---- */

  $("tab-auth-login").addEventListener("click", () => setAuthMode("login"));
  $("tab-auth-register").addEventListener("click", () => setAuthMode("register"));
  $("auth-form").addEventListener("submit", handleAuthSubmit);
  $("auth-mfa-form").addEventListener("submit", handleMfaLoginVerify);
  $("btn-mfa-back").addEventListener("click", () => {
    state.mfaChallengeToken = null;
    $("auth-mfa-view").classList.add("hidden");
    $("auth-primary-view").classList.remove("hidden");
    setAuthError("");
  });

  $("btn-account").addEventListener("click", openSecurityModal);
  $("btn-close-security").addEventListener("click", closeSecurityModal);
  $("btn-logout").addEventListener("click", handleLogout);

  document.querySelectorAll(".seg-tab[data-sec-tab]").forEach((btn) => {
    btn.addEventListener("click", () => switchSecurityTab(btn.dataset.secTab));
  });

  $("btn-mfa-start").addEventListener("click", handleStartMfaSetup);
  $("btn-copy-mfa-secret").addEventListener("click", async () => {
    await navigator.clipboard.writeText($("mfa-secret-display").value);
    showBanner("Copied TOTP secret to clipboard.");
  });
  $("mfa-verify-setup-form").addEventListener("submit", handleVerifyMfaSetup);
  $("btn-copy-recovery").addEventListener("click", async () => {
    await navigator.clipboard.writeText(state.mfaRecoveryCodes.join("\n"));
    showBanner("Copied backup recovery codes to clipboard.");
  });
  $("mfa-disable-form").addEventListener("submit", handleDisableMfa);
  $("change-password-form").addEventListener("submit", handleChangePassword);
  $("btn-revoke-other-sessions").addEventListener("click", async () => {
    const res = await apiFetch("/api/auth/sessions/revoke-others", { method: "POST" });
    await loadSessions();
    showBanner(`Signed out ${res.revoked_count} other session(s).`);
  });

  $("btn-test-okta").addEventListener("click", handleTestOkta);
  $("btn-copy-okta-redirect").addEventListener("click", async () => {
    const val = $("okta-redirect-uri").value.trim() || `${window.location.origin}/api/auth/okta/callback`;
    await navigator.clipboard.writeText(val);
    showBanner("Copied Okta callback redirect URI.");
  });
  $("okta-config-form").addEventListener("submit", handleSaveOktaConfig);

  $("btn-close-drawer").addEventListener("click", closeDrawer);
  $("drawer-backdrop").addEventListener("click", closeDrawer);
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      closeDrawer();
      closeSourcesModal();
      closeAlertsModal();
      closeSecurityModal();
      $("briefing-modal").classList.add("hidden");
      $("kev-modal")?.classList.add("hidden");
      $("iocs-modal")?.classList.add("hidden");
      $("adversary-modal")?.classList.add("hidden");
    }
  });
}

/* ---- Auth Gate & Security Center Logic ---- */

function setAuthError(msg) {
  const box = $("auth-error-box");
  if (!msg) {
    box.textContent = "";
    box.classList.add("hidden");
  } else {
    box.textContent = msg;
    box.classList.remove("hidden");
  }
}

function setAuthMode(mode) {
  state.authMode = mode;
  const isRegister = mode === "register";
  $("tab-auth-login").classList.toggle("active", !isRegister);
  $("tab-auth-register").classList.toggle("active", isRegister);
  $("auth-name-group").classList.toggle("hidden", !isRegister);
  $("auth-name").required = isRegister;
  $("auth-password").autocomplete = isRegister ? "new-password" : "current-password";
  $("auth-password").placeholder = isRegister ? "Minimum 10 characters" : "Enter your password";
  $("btn-auth-submit").textContent =
    state.authProviders?.needs_bootstrap && isRegister
      ? "Create Administrator Account"
      : isRegister
      ? "Create Account"
      : "Sign In";
  setAuthError("");
}

function showAuthGate(errorMsg = "") {
  state.currentUser = null;
  state.currentSession = null;
  $("app").classList.add("hidden");
  $("auth-screen").classList.remove("hidden");

  const prov = state.authProviders;
  if (prov) {
    $("auth-bootstrap-note").classList.toggle("hidden", !prov.needs_bootstrap);
    $("tab-auth-register").classList.toggle("hidden", !prov.needs_bootstrap && !prov.allow_registration);
    if (prov.needs_bootstrap) {
      setAuthMode("register");
    } else {
      setAuthMode("login");
    }
    $("okta-sso-section").classList.toggle("hidden", !prov.okta_enabled);
    if (prov.okta_enabled && prov.okta_issuer) {
      $("okta-issuer-hint").textContent = prov.okta_issuer;
    }
  }

  if (state.mfaChallengeToken) {
    $("auth-primary-view").classList.add("hidden");
    $("auth-mfa-view").classList.remove("hidden");
    $("auth-mfa-code").focus();
  } else {
    $("auth-mfa-view").classList.add("hidden");
    $("auth-primary-view").classList.remove("hidden");
  }
  setAuthError(errorMsg);
}

function showAppShell() {
  $("auth-screen").classList.add("hidden");
  $("app").classList.remove("hidden");
  renderAccountButton();
}

function renderAccountButton() {
  const btn = $("btn-account");
  const user = state.currentUser;
  if (!user) {
    btn.classList.add("hidden");
    return;
  }
  btn.classList.remove("hidden");
  $("account-label").textContent = user.display_name || user.email;
  const dot = $("account-mfa-dot");
  dot.className = `status-dot ${user.mfa_enabled || user.auth_provider === "okta" ? "ok" : ""}`;
}

async function handleAuthSubmit(e) {
  e.preventDefault();
  setAuthError("");
  const email = $("auth-email").value.trim();
  const password = $("auth-password").value;
  const isRegister = state.authMode === "register";

  try {
    const endpoint = isRegister ? "/api/auth/register" : "/api/auth/login";
    const body = isRegister
      ? { email, display_name: $("auth-name").value.trim(), password }
      : { email, password };
    const res = await apiFetch(endpoint, { method: "POST", body: JSON.stringify(body) });

    if (res.status === "mfa_required") {
      state.mfaChallengeToken = res.mfa_challenge_token;
      $("auth-primary-view").classList.add("hidden");
      $("auth-mfa-view").classList.remove("hidden");
      $("auth-mfa-code").value = "";
      $("auth-mfa-code").focus();
      return;
    }

    state.currentUser = res.user;
    state.currentSession = res.session;
    state.authProviders = await apiFetch("/api/auth/providers");
    $("auth-password").value = "";
    showAppShell();
    await loadAll();
    if (res.mfa_setup_recommended && !res.user.mfa_enabled) {
      showBanner("Signed in. Enable TOTP MFA in Account & Security to protect your account.");
    } else {
      showBanner(`Signed in as ${res.user.display_name} (${res.user.role}).`);
    }
  } catch (err) {
    setAuthError(err.message);
  }
}

async function handleMfaLoginVerify(e) {
  e.preventDefault();
  setAuthError("");
  const code = $("auth-mfa-code").value.trim();
  try {
    const res = await apiFetch("/api/auth/mfa/verify-login", {
      method: "POST",
      body: JSON.stringify({ challenge_token: state.mfaChallengeToken, code }),
    });
    state.mfaChallengeToken = null;
    state.currentUser = res.user;
    state.currentSession = res.session;
    $("auth-mfa-code").value = "";
    // Clean any ?mfa_challenge from URL
    if (window.location.search) {
      window.history.replaceState({}, document.title, "/");
    }
    showAppShell();
    await loadAll();
    showBanner(`MFA verified. Signed in as ${res.user.display_name}.`);
  } catch (err) {
    setAuthError(err.message);
  }
}

async function handleLogout() {
  await apiFetch("/api/auth/logout", { method: "POST" }).catch(() => {});
  closeSecurityModal();
  state.authProviders = await apiFetch("/api/auth/providers");
  showAuthGate("");
}

function openSecurityModal() {
  $("security-modal").classList.remove("hidden");
  renderMfaPanel();
  const isAdmin = state.currentUser?.role === "admin";
  $("tab-btn-okta").classList.toggle("hidden", !isAdmin);
  $("tab-btn-users").classList.toggle("hidden", !isAdmin);
  switchSecurityTab("mfa");
  loadSessions();
  if (isAdmin) {
    loadOktaConfig();
    loadUsersAdmin();
  }
}

function closeSecurityModal() {
  $("security-modal").classList.add("hidden");
}

function switchSecurityTab(tab) {
  state.secTab = tab;
  document.querySelectorAll(".seg-tab[data-sec-tab]").forEach((b) =>
    b.classList.toggle("active", b.dataset.secTab === tab)
  );
  for (const name of ["mfa", "sessions", "okta", "users"]) {
    $(`sec-pane-${name}`).classList.toggle("hidden", name !== tab);
  }
}

function renderMfaPanel() {
  const u = state.currentUser;
  if (!u) return;
  $("security-user-summary").textContent =
    `${u.display_name} (${u.email}) · Role: ${u.role.toUpperCase()} · Provider: ${u.auth_provider.toUpperCase()}`;

  const statusBox = $("mfa-status-box");
  if (u.mfa_enabled) {
    statusBox.innerHTML = `<span class="status-dot ok"></span><strong>TOTP Authenticator MFA is ENABLED</strong>`;
    $("mfa-enroll-start").classList.add("hidden");
    $("mfa-enroll-verify").classList.add("hidden");
    $("mfa-disable-form").classList.remove("hidden");
    $("mfa-disable-pw-group").classList.toggle("hidden", u.auth_provider !== "local");
  } else {
    statusBox.innerHTML = `<span class="status-dot"></span><strong>TOTP MFA is not yet enrolled</strong>${
      u.auth_provider === "okta" ? " (Okta IdP MFA applies on SSO sign-in)" : ""
    }`;
    $("mfa-enroll-start").classList.remove("hidden");
    $("mfa-disable-form").classList.add("hidden");
  }

  $("change-password-form").classList.toggle("hidden", u.auth_provider !== "local");
}

async function handleStartMfaSetup() {
  try {
    const res = await apiFetch("/api/auth/mfa/setup", { method: "POST" });
    $("mfa-secret-display").value = res.secret;
    $("mfa-uri-display").value = res.otpauth_uri;
    $("mfa-setup-code").value = "";
    $("mfa-enroll-start").classList.add("hidden");
    $("mfa-enroll-verify").classList.remove("hidden");
    $("mfa-recovery-box").classList.add("hidden");
  } catch (err) {
    showBanner(err.message, true);
  }
}

async function handleVerifyMfaSetup(e) {
  e.preventDefault();
  try {
    const res = await apiFetch("/api/auth/mfa/verify-setup", {
      method: "POST",
      body: JSON.stringify({ code: $("mfa-setup-code").value.trim() }),
    });
    state.currentUser.mfa_enabled = true;
    state.mfaRecoveryCodes = res.recovery_codes || [];
    $("mfa-recovery-grid").innerHTML = state.mfaRecoveryCodes
      .map((c) => `<div class="recovery-code">${escapeHtml(c)}</div>`)
      .join("");
    $("mfa-recovery-box").classList.remove("hidden");
    renderAccountButton();
    renderMfaPanel();
    showBanner("Authenticator MFA enabled! Save your backup recovery codes.");
  } catch (err) {
    showBanner(err.message, true);
  }
}

async function handleDisableMfa(e) {
  e.preventDefault();
  try {
    await apiFetch("/api/auth/mfa/disable", {
      method: "POST",
      body: JSON.stringify({
        password: $("mfa-disable-password").value || null,
        code: $("mfa-disable-code").value.trim(),
      }),
    });
    state.currentUser.mfa_enabled = false;
    $("mfa-disable-password").value = "";
    $("mfa-disable-code").value = "";
    $("mfa-recovery-box").classList.add("hidden");
    renderAccountButton();
    renderMfaPanel();
    showBanner("TOTP MFA has been disabled on your account.");
  } catch (err) {
    showBanner(err.message, true);
  }
}

async function handleChangePassword(e) {
  e.preventDefault();
  try {
    const res = await apiFetch("/api/auth/password", {
      method: "POST",
      body: JSON.stringify({
        current_password: $("pw-current").value,
        new_password: $("pw-new").value,
      }),
    });
    $("pw-current").value = "";
    $("pw-new").value = "";
    await loadSessions();
    showBanner(`Password updated (${res.other_sessions_revoked} other session(s) revoked).`);
  } catch (err) {
    showBanner(err.message, true);
  }
}

async function loadSessions() {
  try {
    state.sessions = await apiFetch("/api/auth/sessions");
    $("tab-sessions-count").textContent = String(state.sessions.length);
    const wrap = $("sessions-table-wrap");
    wrap.innerHTML = `
      <table class="sources-table">
        <thead>
          <tr>
            <th>Session</th>
            <th>Auth Method</th>
            <th>IP Address</th>
            <th>Last Seen</th>
            <th>Expires</th>
            <th style="text-align:right">Action</th>
          </tr>
        </thead>
        <tbody>
          ${state.sessions
            .map(
              (s) => `
            <tr>
              <td>
                <strong>${s.is_current ? "Current Session" : `Session #${s.id}`}</strong>
                ${s.mfa_verified ? `<span class="pill" style="margin-left:6px;color:var(--low)">MFA</span>` : ""}
                <div class="source-url-cell" title="${escapeHtml(s.user_agent || "")}">${escapeHtml(s.user_agent || "Unknown client")}</div>
              </td>
              <td class="mono-meta">${escapeHtml(s.auth_method)}</td>
              <td class="mono-meta">${escapeHtml(s.ip_address || "—")}</td>
              <td>${relativeTime(s.last_seen_at)}</td>
              <td class="mono-meta">${escapeHtml(s.expires_at.slice(0, 16).replace("T", " "))}</td>
              <td>
                <div class="row-actions">
                  ${
                    s.is_current
                      ? `<span class="mono-meta">Active</span>`
                      : `<button class="btn btn-danger btn-sm" data-revoke-session="${s.id}" type="button">Revoke</button>`
                  }
                </div>
              </td>
            </tr>`
            )
            .join("")}
        </tbody>
      </table>`;

    wrap.querySelectorAll("button[data-revoke-session]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        await apiFetch(`/api/auth/sessions/${btn.dataset.revokeSession}`, { method: "DELETE" });
        await loadSessions();
        showBanner("Session revoked.");
      });
    });
  } catch {
    // Ignore when auth disabled
  }
}

async function loadOktaConfig() {
  try {
    const cfg = await apiFetch("/api/auth/okta/config");
    state.oktaConfig = cfg;
    $("okta-issuer").value = cfg.issuer || "";
    $("okta-client-id").value = cfg.client_id || "";
    $("okta-client-secret").value = "";
    $("okta-client-secret").placeholder = cfg.has_client_secret
      ? "Secret saved (enter new value to replace)"
      : "Optional for PKCE public apps";
    $("okta-redirect-uri").value = cfg.redirect_uri || `${window.location.origin}/api/auth/okta/callback`;
    $("okta-admin-group").value = cfg.admin_group || "";
    $("okta-domains").value = (cfg.allowed_domains || []).join(", ");
    $("okta-scopes").value = cfg.scopes || "openid profile email groups";
    $("okta-trust-mfa").checked = Boolean(cfg.trust_idp_mfa);
  } catch {
    // Non-admin or auth disabled
  }
}

async function handleTestOkta() {
  const issuer = $("okta-issuer").value.trim();
  const out = $("okta-test-result");
  if (!issuer) {
    out.textContent = "Enter an Okta Issuer URL first.";
    out.className = "helper-text err";
    return;
  }
  out.textContent = "Checking Okta /.well-known/openid-configuration...";
  out.className = "helper-text";
  try {
    const res = await apiFetch("/api/auth/okta/test", {
      method: "POST",
      body: JSON.stringify({ issuer }),
    });
    if (res.ok) {
      out.textContent = `OK: Discovered ${res.authorization_endpoint}`;
      out.className = "helper-text ok";
    } else {
      out.textContent = `Discovery failed: ${res.error}`;
      out.className = "helper-text err";
    }
  } catch (err) {
    out.textContent = `Discovery failed: ${err.message}`;
    out.className = "helper-text err";
  }
}

async function handleSaveOktaConfig(e) {
  e.preventDefault();
  const payload = {
    issuer: $("okta-issuer").value.trim(),
    client_id: $("okta-client-id").value.trim(),
    redirect_uri: $("okta-redirect-uri").value.trim(),
    admin_group: $("okta-admin-group").value.trim(),
    scopes: $("okta-scopes").value.trim() || "openid profile email groups",
    allowed_domains: $("okta-domains")
      .value.split(",")
      .map((s) => s.trim())
      .filter(Boolean),
    trust_idp_mfa: $("okta-trust-mfa").checked,
  };
  const secretInput = $("okta-client-secret").value.trim();
  if (secretInput) {
    payload.client_secret = secretInput;
  }
  try {
    const updated = await apiFetch("/api/auth/okta/config", {
      method: "PUT",
      body: JSON.stringify(payload),
    });
    state.oktaConfig = updated;
    state.authProviders = await apiFetch("/api/auth/providers");
    showBanner(
      updated.enabled
        ? `Okta OIDC SSO saved and enabled (${updated.issuer}).`
        : "Okta OIDC config saved (set Issuer and Client ID to enable SSO)."
    );
  } catch (err) {
    showBanner(err.message, true);
  }
}

async function loadUsersAdmin() {
  try {
    state.users = await apiFetch("/api/auth/users");
    const wrap = $("users-table-wrap");
    wrap.innerHTML = `
      <table class="sources-table">
        <thead>
          <tr>
            <th>User</th>
            <th>Role</th>
            <th>Provider</th>
            <th>MFA</th>
            <th>Last Login</th>
            <th style="text-align:right">Actions</th>
          </tr>
        </thead>
        <tbody>
          ${state.users
            .map(
              (u) => `
            <tr style="${u.is_active ? "" : "opacity:0.5"}">
              <td>
                <strong>${escapeHtml(u.display_name)}</strong>
                <div class="source-url-cell">${escapeHtml(u.email)}</div>
              </td>
              <td class="mono-meta">${escapeHtml(u.role.toUpperCase())}</td>
              <td class="mono-meta">${escapeHtml(u.auth_provider.toUpperCase())}</td>
              <td class="mono-meta">${u.mfa_enabled ? "ON" : "OFF"}</td>
              <td>${relativeTime(u.last_login_at)}</td>
              <td>
                <div class="row-actions">
                  ${
                    u.mfa_enabled
                      ? `<button class="btn btn-secondary btn-sm" data-user-reset-mfa="${u.id}" type="button">Reset MFA</button>`
                      : ""
                  }
                  ${
                    state.currentUser && u.id !== state.currentUser.id
                      ? `<button class="btn btn-danger btn-sm" data-user-toggle="${u.id}" type="button">${u.is_active ? "Deactivate" : "Activate"}</button>`
                      : `<span class="mono-meta">You</span>`
                  }
                </div>
              </td>
            </tr>`
            )
            .join("")}
        </tbody>
      </table>`;

    wrap.querySelectorAll("button[data-user-reset-mfa]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        await apiFetch(`/api/auth/users/${btn.dataset.userResetMfa}/reset-mfa`, { method: "POST" });
        await loadUsersAdmin();
        showBanner("Reset TOTP MFA for user.");
      });
    });
    wrap.querySelectorAll("button[data-user-toggle]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        await apiFetch(`/api/auth/users/${btn.dataset.userToggle}/toggle-active`, { method: "POST" });
        await loadUsersAdmin();
        showBanner("Updated user account status.");
      });
    });
  } catch {
    // Non-admin
  }
}

/* ---- Adversary Activity Center (Ransomware Leaks, IAB/Stealer Watch, Tradecraft Trends) ---- */

function openAdversaryModal() {
  $("adversary-modal").classList.remove("hidden");
  loadAdversaryCenter();
}

function switchAdversaryTab(tab) {
  document.querySelectorAll(".seg-tab[data-adv-tab]").forEach((b) =>
    b.classList.toggle("active", b.dataset.advTab === tab)
  );
  $("adv-pane-ransomware").classList.toggle("hidden", tab !== "ransomware");
  $("adv-pane-exposures").classList.toggle("hidden", tab !== "exposures");
  $("adv-pane-tradecraft").classList.toggle("hidden", tab !== "tradecraft");
  $("adv-pane-malware")?.classList.toggle("hidden", tab !== "malware");
  if (tab === "tradecraft") renderTradecraftTrends();
  if (tab === "malware") loadMalwareFamilies();
}

async function loadAdversaryCenter() {
  const prof = await apiFetch("/api/adversary/profile");
  $("prof-domains").value = (prof.org_domains || []).join(", ");
  $("prof-sectors").value = (prof.sectors || []).join(", ");
  $("prof-peers").value = (prof.peer_keywords || []).join(", ");
  await Promise.all([loadRansomwareVictims(), loadExposures(), loadMalwareFamilies()]);
  renderTradecraftTrends();
}

async function loadMalwareFamilies() {
  const wrap = $("malware-list");
  if (!wrap) return;
  const params = new URLSearchParams();
  const q = ($("malware-search")?.value || "").trim();
  const plat = $("malware-platform")?.value || "";
  if (q) params.set("search", q);
  if (plat) params.set("platform", plat);
  if ($("malware-active-only")?.checked) params.set("active_only", "true");
  params.set("limit", "200");
  try {
    const families = await apiFetch(`/api/malware-families?${params.toString()}`);
    if ($("adv-malware-count")) $("adv-malware-count").textContent = String(families.length);
    if (!families.length) {
      wrap.innerHTML = `<div class="muted-text" style="padding:18px;text-align:center">No Malpedia malware families match your current filter.</div>`;
      return;
    }
    wrap.innerHTML = families
      .map((m) => {
        const hits = [];
        if (m.cluster_count) hits.push(`<span class="kev-pill">${m.cluster_count} Cluster${m.cluster_count === 1 ? "" : "s"}</span>`);
        if (m.ioc_count) hits.push(`<span class="pill pill-corrob">${m.ioc_count} IOC${m.ioc_count === 1 ? "" : "s"}</span>`);
        const aliasesHtml = (m.aliases || []).length
          ? `<div class="mono-meta" style="margin-top:3px">Aliases: ${escapeHtml(m.aliases.slice(0, 6).join(", "))}</div>`
          : "";
        const actorsHtml = (m.actors || []).length
          ? `<div class="entity-row" style="margin-top:5px">${m.actors.slice(0, 5).map((a) => `<span class="pill pill-actor">${escapeHtml(a)}</span>`).join("")}</div>`
          : "";
        return `
          <div class="alert-event-card">
            <div class="alert-event-body">
              <div class="cluster-kicker">
                <span class="pill pill-malware">${escapeHtml(m.common_name)}</span>
                <span class="pill">${escapeHtml((m.platform || "multi").toUpperCase())}</span>
                ${hits.join("")}
                <span class="mono-meta">${escapeHtml(m.source || "Malpedia")}</span>
              </div>
              ${m.description ? `<div class="muted-text" style="font-size:12.5px;margin-top:4px">${escapeHtml(m.description.slice(0, 320))}${m.description.length > 320 ? "…" : ""}</div>` : ""}
              ${aliasesHtml}
              ${actorsHtml}
            </div>
            <div class="alert-event-actions">
              ${m.yara_url ? `<a class="btn btn-secondary btn-sm" href="${escapeHtml(m.yara_url)}" target="_blank" rel="noopener noreferrer">YARA ↗</a>` : ""}
              ${m.malpedia_url ? `<a class="btn btn-secondary btn-sm" href="${escapeHtml(m.malpedia_url)}" target="_blank" rel="noopener noreferrer">Malpedia ↗</a>` : ""}
            </div>
          </div>`;
      })
      .join("");
  } catch (err) {
    wrap.innerHTML = `<div class="muted-text" style="padding:18px;text-align:center">Failed to load malware families: ${escapeHtml(err.message)}</div>`;
  }
}

async function handleSaveOrgProfile(e) {
  e.preventDefault();
  const split = (id) =>
    $(id)
      .value.split(",")
      .map((s) => s.trim())
      .filter(Boolean);
  await apiFetch("/api/adversary/profile", {
    method: "PUT",
    body: JSON.stringify({
      org_domains: split("prof-domains"),
      sectors: split("prof-sectors"),
      peer_keywords: split("prof-peers"),
    }),
  });
  await loadRansomwareVictims();
  showBanner("Saved Org Watch Profile — ransomware sector & peer highlighting updated.");
}

async function loadRansomwareVictims() {
  const params = new URLSearchParams();
  const q = $("ransom-search").value.trim();
  if (q) params.set("search", q);
  if ($("ransom-profile-only").checked) params.set("profile_only", "true");
  const victims = await apiFetch(`/api/adversary/ransomware?${params.toString()}`);
  $("adv-ransom-count").textContent = String(victims.length);
  const wrap = $("ransomware-list");
  if (!victims.length) {
    wrap.innerHTML = `<div class="muted-text" style="padding:18px;text-align:center">No ransomware leak-site listings match your current sector/peer filter.</div>`;
    return;
  }
  wrap.innerHTML = victims
    .map(
      (v) => `
      <div class="alert-event-card">
        <div class="alert-event-body">
          <div class="cluster-kicker">
            <span class="tier-badge ${v.matches_org_profile ? "critical" : "medium"}">${escapeHtml(v.group_name)}</span>
            <span class="vector-tag">${escapeHtml(v.sector)}</span>
            ${v.country ? `<span class="pill">${escapeHtml(v.country)}</span>` : ""}
            ${v.matches_org_profile ? `<span class="kev-pill">SECTOR / PEER MATCH</span>` : ""}
            <span class="mono-meta">${relativeTime(v.discovered_at)}</span>
          </div>
          <strong>${escapeHtml(v.victim_name)}</strong>
          ${v.description ? `<div class="muted-text" style="font-size:12.5px">${escapeHtml(v.description)}</div>` : ""}
        </div>
        ${
          v.source_url
            ? `<div class="alert-event-actions"><a class="btn btn-secondary btn-sm" href="${escapeHtml(v.source_url)}" target="_blank" rel="noopener noreferrer">Source ↗</a></div>`
            : ""
        }
      </div>`
    )
    .join("");
}

async function loadExposures() {
  const list = await apiFetch("/api/adversary/exposures");
  const openCount = list.filter((x) => x.status !== "resolved").length;
  $("adv-exp-count").textContent = String(openCount);
  const wrap = $("exposures-list");
  if (!list.length) {
    wrap.innerHTML = `<div class="muted-text" style="padding:18px;text-align:center">No IAB listings or infostealer domain mentions recorded.</div>`;
    return;
  }
  wrap.innerHTML = list
    .map(
      (e) => `
      <div class="alert-event-card ${e.status === "resolved" ? "acked" : ""}">
        <div class="alert-event-body">
          <div class="cluster-kicker">
            <span class="tier-badge ${escapeHtml(e.severity)}">${e.mention_type === "iab_listing" ? "IAB LISTING" : "INFOSTEALER LOG"}</span>
            <span class="pill pill-cve">${escapeHtml(e.matched_domain)}</span>
            ${e.actor_or_stealer ? `<span class="pill pill-actor">${escapeHtml(e.actor_or_stealer)}</span>` : ""}
            <span class="mono-meta">${e.confidence}% conf · ${relativeTime(e.observed_at)}</span>
          </div>
          <strong>${escapeHtml(e.access_type || e.matched_domain)}</strong>
          <div class="muted-text" style="font-size:12.5px">${escapeHtml(e.summary)}</div>
        </div>
        <div class="alert-event-actions">
          ${
            e.status !== "resolved"
              ? `<button class="btn btn-secondary btn-sm" data-exp-status="${e.id}" data-next="investigating" type="button">${e.status === "investigating" ? "Investigating" : "Investigate"}</button>
                 <button class="btn btn-ghost btn-sm" data-exp-status="${e.id}" data-next="resolved" type="button">Resolve</button>`
              : `<button class="btn btn-ghost btn-sm" data-exp-status="${e.id}" data-next="open" type="button">Reopen</button>`
          }
        </div>
      </div>`
    )
    .join("");

  wrap.querySelectorAll("button[data-exp-status]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      await apiFetch(`/api/adversary/exposures/${btn.dataset.expStatus}/status?status=${btn.dataset.next}`, {
        method: "POST",
      });
      await Promise.all([loadExposures(), loadStats()]);
    });
  });
}

async function handleCreateExposure(e) {
  e.preventDefault();
  await apiFetch("/api/adversary/exposures", {
    method: "POST",
    body: JSON.stringify({
      mention_type: $("exp-type").value,
      matched_domain: $("exp-domain").value.trim(),
      actor_or_stealer: $("exp-actor").value.trim() || null,
      severity: $("exp-severity").value,
      access_type: $("exp-access").value.trim() || null,
      summary: $("exp-summary").value.trim() || "Manually logged exposure mention.",
    }),
  });
  $("exposure-form").reset();
  await Promise.all([loadExposures(), loadStats()]);
  showBanner("Recorded IAB / infostealer exposure mention.");
}

async function handleHudsonRockCheck() {
  const domain = $("exp-domain").value.trim() || ($("prof-domains").value.split(",")[0] || "").trim();
  if (!domain) {
    showBanner("Enter a domain first (e.g. company.com).", true);
    return;
  }
  const res = await apiFetch(`/api/adversary/exposures/check-domain?domain=${encodeURIComponent(domain)}`, {
    method: "POST",
  });
  if (!res.ok) {
    showBanner(res.error || "OSINT domain check failed.", true);
    return;
  }
  await Promise.all([loadExposures(), loadStats()]);
  showBanner(`Hudson Rock OSINT for ${res.domain}: ${res.total} stealer record(s) (${res.employees} employee, ${res.users} user).`);
}

function renderTradecraftTrends() {
  const clusters = state.clusters || [];
  const buckets = {
    "RMM Tool Abuse": clusters.filter((c) => /rmm|anydesk|screenconnect|atera|rustdesk|meshagent/i.test(`${c.primary_attack_vector} ${c.title} ${c.summary}`)),
    "BYOVD & LOLDrivers": clusters.filter((c) => /byovd|loldrivers|driver|kernel/i.test(`${c.primary_attack_vector} ${c.title} ${c.summary}`)),
    "LOLBins & Loaders/Stealers": clusters.filter((c) => /lolbin|clickfix|stealer|lumma|powershell|loader/i.test(`${c.primary_attack_vector} ${c.title} ${c.summary}`)),
    "Detection Content (Sigma / YARA / Nuclei)": clusters.filter((c) => (c.categories || []).includes("detection_content")),
  };
  $("tradecraft-summary-grid").innerHTML = Object.entries(buckets)
    .map(
      ([label, items]) => `
      <div class="trend-card">
        <div class="mono-meta">${escapeHtml(label)}</div>
        <div style="font-size:22px;font-weight:700;font-family:var(--font-mono);color:var(--accent-text);margin-top:4px">${items.length}</div>
        <div class="muted-text" style="font-size:11.5px">active correlated cluster(s)</div>
      </div>`
    )
    .join("");

  const relevant = clusters.filter((c) =>
    (c.categories || []).some((cat) => ["adversary_campaign", "tradecraft", "detection_content"].includes(cat))
  );
  $("tradecraft-clusters-list").innerHTML = relevant.length
    ? relevant
        .map(
          (c) => `
          <div class="alert-event-card">
            <div class="alert-event-body">
              <div class="cluster-kicker">
                <span class="tier-badge ${escapeHtml(c.severity_tier)}">${escapeHtml(c.severity_tier.toUpperCase())} · ${Math.round(c.priority_score)}</span>
                <span class="vector-tag">${escapeHtml(c.primary_attack_vector)}</span>
                ${(c.mitre_techniques || []).slice(0, 3).map((t) => `<span class="pill pill-mitre">${escapeHtml(t)}</span>`).join("")}
              </div>
              <strong>${escapeHtml(c.title)}</strong>
            </div>
            <div class="alert-event-actions">
              <button class="btn btn-primary btn-sm" data-open-cql="${c.id}" type="button">Draft CQL</button>
            </div>
          </div>`
        )
        .join("")
    : `<div class="muted-text" style="padding:14px">No tradecraft or campaign clusters in the current view.</div>`;

  $("tradecraft-clusters-list").querySelectorAll("button[data-open-cql]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      $("adversary-modal").classList.add("hidden");
      const cid = Number(btn.dataset.openCql);
      await openClusterDetail(cid);
      await loadClusterCqlHunt(cid);
    });
  });
}

/* ---- Expiring IOCs & Pyramid of Pain Modal ---- */

function openIocsModal() {
  $("iocs-modal").classList.remove("hidden");
  loadIocs();
}

function formatExpiryCountdown(expiresAt, isExpired) {
  if (isExpired) return "EXPIRED";
  const diffMs = new Date(expiresAt).getTime() - Date.now();
  const hours = Math.max(0, Math.floor(diffMs / 3600000));
  if (hours < 24) return `${hours}h left`;
  return `${Math.ceil(hours / 24)}d left`;
}

async function loadIocs() {
  const params = new URLSearchParams();
  const q = $("ioc-search").value.trim();
  const t = $("ioc-type-filter").value;
  if (q) params.set("search", q);
  if (t) params.set("ioc_type", t);
  if ($("ioc-show-expired").checked) params.set("include_expired", "true");
  const iocs = await apiFetch(`/api/iocs?${params.toString()}`);

  const s = state.stats || {};
  $("ioc-pyramid-bar").innerHTML = `
    <div class="scheduler-info" style="flex-wrap:wrap;gap:10px">
      <strong style="color:var(--accent-text)">Pyramid of Pain Policy:</strong>
      <span class="mono-meta">Active IOCs: <strong>${s.active_iocs_count ?? iocs.filter((i) => !i.is_expired).length}</strong> · Auto-Expired: <strong>${s.expired_iocs_count ?? 0}</strong> · Default TTLs: IP 7d, URL 14d, Domain/Hash 30d, BYOVD Driver 180d</span>
    </div>
  `;

  const wrap = $("iocs-table-wrap");
  if (!iocs.length) {
    wrap.innerHTML = `<div class="muted-text" style="padding:18px;text-align:center">No IOCs match the current filter. Toggle "Show Expired" or add an indicator.</div>`;
    return;
  }
  wrap.innerHTML = `
    <table class="sources-table">
      <thead>
        <tr>
          <th>Indicator &amp; Context</th>
          <th>Type</th>
          <th>Conf</th>
          <th>Expiry</th>
          <th style="text-align:right">Actions</th>
        </tr>
      </thead>
      <tbody>
        ${iocs
          .map((i) => {
            const enr = i.enrichment || {};
            const chips = [];
            if (enr.shodan) {
              const ports = (enr.shodan.ports || []).slice(0, 5).join(", ");
              const vulns = (enr.shodan.vulns || []).length;
              if (ports) chips.push(`<span class="pill" title="Shodan InternetDB open ports">Ports: ${escapeHtml(ports)}</span>`);
              if (vulns) chips.push(`<span class="kev-pill" title="Shodan InternetDB known host CVEs">${vulns} CVEs</span>`);
            }
            if (enr.greynoise) {
              if (enr.greynoise.riot) {
                chips.push(`<span class="pill pill-riot" title="GreyNoise RIOT: Known benign business service (${escapeHtml(enr.greynoise.name || "RIOT")})">GN: RIOT (${escapeHtml(enr.greynoise.name || "Benign")})</span>`);
              } else if (enr.greynoise.classification === "malicious") {
                chips.push(`<span class="vckev-pill" title="GreyNoise classification: malicious">GN: MALICIOUS</span>`);
              } else if (enr.greynoise.noise) {
                chips.push(`<span class="pill" title="GreyNoise: Opportunistic internet scanner noise">GN: NOISE</span>`);
              }
            }
            if (enr.otx && enr.otx.pulse_count > 0) {
              chips.push(`<span class="pill pill-mitre" title="AlienVault OTX pulse sightings">OTX: ${enr.otx.pulse_count} pulses</span>`);
            }
            if (enr.abuseipdb && enr.abuseipdb.abuse_confidence_score !== undefined && enr.abuseipdb.abuse_confidence_score !== null) {
              const abScore = Number(enr.abuseipdb.abuse_confidence_score);
              const abClass = abScore >= 75 ? "pill-abuse-high" : abScore >= 25 ? "pill-abuse-med" : "";
              const abTip = `AbuseIPDB: ${abScore}% confidence · ${enr.abuseipdb.total_reports || 0} reports${enr.abuseipdb.isp ? ` · ${enr.abuseipdb.isp}` : ""}${enr.abuseipdb.country_code ? ` (${enr.abuseipdb.country_code})` : ""}`;
              chips.push(`<span class="pill ${abClass}" title="${escapeHtml(abTip)}">AbuseIPDB: ${abScore}%</span>`);
            }
            if (
              enr.crowdsec &&
              (enr.crowdsec.reputation !== "unknown" ||
                (enr.crowdsec.behaviors || []).length > 0 ||
                enr.crowdsec.background_noise_score != null)
            ) {
              const beh = (enr.crowdsec.behaviors || []).slice(0, 2).join(", ");
              const bg = enr.crowdsec.background_noise_score;
              const csLabel = beh ? `CrowdSec: ${beh}` : `CrowdSec: Score ${bg ?? "?"}/5`;
              const csTip = `CrowdSec CTI · Reputation: ${enr.crowdsec.reputation || "unknown"} · BG Noise: ${bg ?? "?"}/5 · Classifications: ${(enr.crowdsec.classifications || []).join(", ") || "none"}`;
              chips.push(`<span class="pill pill-crowdsec" title="${escapeHtml(csTip)}">${escapeHtml(csLabel)}</span>`);
            }
            if ((i.corroboration_count || 1) > 1) {
              const corrTip = `Corroborated by: ${(i.corroborating_sources || []).join(", ")}`;
              chips.push(`<span class="pill pill-corrob" title="${escapeHtml(corrTip)}">${i.corroboration_count}x Corroborated</span>`);
            }
            if (i.malware_family) {
              chips.push(`<span class="pill pill-malware" title="Malware family (Malpedia)">${escapeHtml(i.malware_family)}</span>`);
            }
            return `
          <tr style="${i.is_expired || i.status !== "active" ? "opacity:0.55" : ""}">
            <td>
              <div class="ioc-value-cell" title="${escapeHtml(i.value)}">${escapeHtml(i.value)}</div>
              <div class="mono-meta">${escapeHtml(i.malware_family || "—")} · ${escapeHtml(i.source_name)}</div>
              ${chips.length ? `<div class="entity-row" style="margin-top:4px">${chips.join("")}</div>` : ""}
            </td>
            <td><span class="pill pill-cve">${escapeHtml(i.ioc_type.toUpperCase())}</span></td>
            <td class="mono-meta">${i.confidence}%</td>
            <td>
              <span class="tier-badge ${i.is_expired ? "info" : "low"}" style="margin:0">${formatExpiryCountdown(i.expires_at, i.is_expired)}</span>
              <div class="mono-meta" style="font-size:10.5px">${escapeHtml(i.expires_at.slice(0, 10))}</div>
            </td>
            <td>
              <div class="row-actions">
                <button class="btn btn-ghost btn-sm" data-ioc-copy="${escapeHtml(i.value)}" type="button">Copy</button>
                <button class="btn btn-secondary btn-sm" data-ioc-toggle="${i.id}" data-next="${i.status === "active" ? "expired" : "active"}" type="button">${i.status === "active" ? "Expire" : "Renew"}</button>
                <button class="btn btn-danger btn-sm" data-ioc-del="${i.id}" type="button">Del</button>
              </div>
            </td>
          </tr>`;
          })
          .join("")}
      </tbody>
    </table>
  `;

  wrap.querySelectorAll("button[data-ioc-copy]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      await navigator.clipboard.writeText(btn.dataset.iocCopy);
      showBanner("Copied IOC value to clipboard.");
    });
  });
  wrap.querySelectorAll("button[data-ioc-toggle]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      await apiFetch(`/api/iocs/${btn.dataset.iocToggle}/status?status=${btn.dataset.next}`, { method: "POST" });
      await Promise.all([loadIocs(), loadStats()]);
    });
  });
  wrap.querySelectorAll("button[data-ioc-del]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      await apiFetch(`/api/iocs/${btn.dataset.iocDel}`, { method: "DELETE" });
      await Promise.all([loadIocs(), loadStats()]);
    });
  });
}

async function handleCreateIoc(e) {
  e.preventDefault();
  const ttlRaw = $("ioc-ttl").value.trim();
  await apiFetch("/api/iocs", {
    method: "POST",
    body: JSON.stringify({
      ioc_type: $("ioc-type").value,
      value: $("ioc-value").value.trim(),
      malware_family: $("ioc-family").value.trim() || null,
      confidence: parseInt($("ioc-confidence").value, 10) || 80,
      ttl_days: ttlRaw ? parseInt(ttlRaw, 10) : null,
      tags: $("ioc-tags")
        .value.split(",")
        .map((t) => t.trim())
        .filter(Boolean),
    }),
  });
  $("ioc-form").reset();
  $("ioc-confidence").value = "85";
  await Promise.all([loadIocs(), loadStats()]);
  showBanner("Added contextual expiring IOC.");
}

async function handleImportStix(e) {
  const file = e.target.files?.[0];
  if (!file) return;
  try {
    if (window.ASTIC_STATIC_MODE) {
      showBanner("STIX 2.1 import requires a live ASTIC server (offline GitHub Pages snapshot is read-only).", true);
      return;
    }
    const raw = await file.text();
    const parsed = JSON.parse(raw);
    const res = await apiFetch("/api/iocs/import-stix", {
      method: "POST",
      body: JSON.stringify({ bundle: parsed, source_name: `STIX Import (${file.name.slice(0, 80)})` }),
    });
    await Promise.all([loadIocs(), loadStats()]);
    showBanner(
      `Imported ${res.iocs_imported} IOC(s) from STIX 2.1 bundle (${res.iocs_dropped_allowlist} benign/allowlisted dropped).`
    );
  } catch (err) {
    showBanner(`STIX 2.1 import failed: ${err.message}`, true);
  } finally {
    e.target.value = "";
  }
}

async function handleEnrichIocs() {
  if (window.ASTIC_STATIC_MODE) {
    showBanner("Live AbuseIPDB/CrowdSec/Shodan/GreyNoise/OTX IOC lookups run on self-hosted ASTIC or GitHub Actions refreshes.");
    return;
  }
  const btn = $("btn-enrich-iocs");
  if (btn) {
    btn.disabled = true;
    btn.textContent = "Enriching...";
  }
  try {
    const res = await apiFetch("/api/iocs/enrich?max_lookups=15", { method: "POST" });
    await loadIocs();
    showBanner(`Enriched ${res.enriched_count || 0} active IOC(s) with passive context.`);
  } catch (err) {
    showBanner(`IOC enrichment failed: ${err.message}`, true);
  } finally {
    if (btn) {
      btn.disabled = false;
      btn.textContent = "Enrich IOCs";
    }
  }
}

/* ---- Self-Service Integrations & Free-Tier API Keys Modal ---- */

async function openIntegrationsModal() {
  $("integrations-modal").classList.remove("hidden");
  await loadIntegrations();
}

async function loadIntegrations() {
  state.integrations = await apiFetch("/api/integrations");
  renderIntegrationsModal();
}

function renderIntegrationsModal() {
  const banner = $("integrations-opsec-banner");
  if (banner) {
    if (window.ASTIC_STATIC_MODE) {
      banner.innerHTML = `
        <div class="scheduler-info">
          <strong style="color:var(--accent-text)">Static GitHub Pages Mode (OPSEC Protected)</strong>
          <span class="mono-meta">API keys are never stored in browser snapshots or public git repos. To enable optional free-tier keys on your fork, add the secret names below under <strong>GitHub Repo → Settings → Secrets and variables → Actions</strong>, or run ASTIC locally/self-hosted to enter keys directly in this UI.</span>
        </div>`;
    } else {
      banner.innerHTML = `
        <div class="scheduler-info">
          <strong style="color:var(--accent-text)">Encrypted Local / Server Key Storage</strong>
          <span class="mono-meta">Keys saved here are encrypted at rest in SQLite (Fernet) and masked in all responses. Environment variables (<code>ASTIC_*</code>) also work as a fallback.</span>
        </div>`;
    }
  }

  const wrap = $("integrations-list");
  if (!wrap) return;
  const items = state.integrations || [];
  if (!items.length) {
    wrap.innerHTML = `<div class="muted-text" style="padding:18px;text-align:center">No integration metadata loaded.</div>`;
    return;
  }

  const sourceBadge = (p) => {
    if (!p.requires_key) return `<span class="tier-badge low" style="margin:0">Always-On Keyless</span>`;
    if (p.key_source === "ui") return `<span class="tier-badge low" style="margin:0">Configured (UI)</span>`;
    if (p.key_source === "env") return `<span class="tier-badge medium" style="margin:0">Configured (Env)</span>`;
    return `<span class="tier-badge info" style="margin:0">Not Configured</span>`;
  };

  wrap.innerHTML = items
    .map((p) => {
      const stepsHtml = (p.setup_steps || []).map((st) => `<li>${escapeHtml(st)}</li>`).join("");
      const capsHtml = (p.capabilities || []).map((cap) => `<span class="pill">${escapeHtml(cap)}</span>`).join("");
      const keyFormHtml = p.requires_key
        ? `
          <div class="integration-key-row">
            <input
              type="password"
              class="integration-key-input"
              data-int-input="${escapeHtml(p.id)}"
              placeholder="${p.masked_key ? `Saved: ${escapeHtml(p.masked_key)} (enter new key to replace)` : `Paste your free ${escapeHtml(p.name)} API key...`}"
              ${window.ASTIC_STATIC_MODE ? "disabled" : ""}
            />
            <button class="btn btn-primary btn-sm" type="button" data-int-save="${escapeHtml(p.id)}" ${window.ASTIC_STATIC_MODE ? "disabled" : ""}>Save Key</button>
            <button class="btn btn-secondary btn-sm" type="button" data-int-test="${escapeHtml(p.id)}" ${window.ASTIC_STATIC_MODE ? "disabled" : ""}>Test</button>
            ${p.key_source === "ui" ? `<button class="btn btn-ghost btn-sm" type="button" data-int-clear="${escapeHtml(p.id)}">Clear</button>` : ""}
          </div>
          <div class="helper-text" data-int-status="${escapeHtml(p.id)}"></div>
          <div class="mono-meta" style="margin-top:4px">
            Env / GitHub Actions Secret: <code>${escapeHtml(p.env_var || "")}</code>
          </div>`
        : `
          <div class="integration-key-row">
            <span class="mono-meta">Active automatically on every enrichment run — zero signup needed.</span>
            ${!window.ASTIC_STATIC_MODE ? `<button class="btn btn-secondary btn-sm" type="button" data-int-test="${escapeHtml(p.id)}">Test Endpoint</button>` : ""}
          </div>
          <div class="helper-text" data-int-status="${escapeHtml(p.id)}"></div>`;

      return `
        <div class="integration-card">
          <div class="integration-card-head">
            <div>
              <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
                <strong style="font-size:14px">${escapeHtml(p.name)}</strong>
                ${sourceBadge(p)}
              </div>
              <div class="mono-meta" style="margin-top:3px">${escapeHtml(p.free_tier)}</div>
            </div>
            <div style="display:flex;gap:6px;flex-wrap:wrap">
              <a class="btn btn-ghost btn-sm" href="${escapeHtml(p.signup_url)}" target="_blank" rel="noopener noreferrer">${p.requires_key ? "Get Free Key ↗" : "Info ↗"}</a>
              <a class="btn btn-ghost btn-sm" href="${escapeHtml(p.docs_url)}" target="_blank" rel="noopener noreferrer">Docs ↗</a>
            </div>
          </div>

          <p class="integration-summary">${escapeHtml(p.summary)}</p>
          <div class="entity-row" style="margin-bottom:10px">${capsHtml}</div>

          ${keyFormHtml}

          <details class="setup-steps-details">
            <summary>How to set up ${escapeHtml(p.name)} (step-by-step)</summary>
            <ol class="setup-steps-list">${stepsHtml}</ol>
          </details>
        </div>`;
    })
    .join("");

  wrap.querySelectorAll("button[data-int-save]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const pid = btn.dataset.intSave;
      const input = wrap.querySelector(`input[data-int-input="${pid}"]`);
      const statusEl = wrap.querySelector(`[data-int-status="${pid}"]`);
      const val = (input?.value || "").trim();
      if (!val) {
        if (statusEl) statusEl.textContent = "Enter an API key first (or click Clear to remove an existing key).";
        return;
      }
      try {
        const res = await apiFetch(`/api/integrations/${pid}`, {
          method: "PUT",
          body: JSON.stringify({ api_key: val }),
        });
        await loadIntegrations();
        if (res.unlocked_feeds > 0) {
          await Promise.all([loadSources(), loadStats()]);
          showBanner(`Saved ${res.integration.name} key and auto-enabled ${res.unlocked_feeds} abuse.ch feed(s)!`);
        } else {
          showBanner(`Saved ${res.integration.name} API key (encrypted at rest).`);
        }
      } catch (err) {
        showBanner(`Failed to save key: ${err.message}`, true);
      }
    });
  });

  wrap.querySelectorAll("button[data-int-clear]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const pid = btn.dataset.intClear;
      try {
        await apiFetch(`/api/integrations/${pid}`, {
          method: "PUT",
          body: JSON.stringify({ api_key: "" }),
        });
        await loadIntegrations();
        showBanner("Cleared stored UI key.");
      } catch (err) {
        showBanner(`Failed to clear key: ${err.message}`, true);
      }
    });
  });

  wrap.querySelectorAll("button[data-int-test]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const pid = btn.dataset.intTest;
      const input = wrap.querySelector(`input[data-int-input="${pid}"]`);
      const statusEl = wrap.querySelector(`[data-int-status="${pid}"]`);
      const override = (input?.value || "").trim() || null;
      if (statusEl) {
        statusEl.textContent = "Testing connection...";
        statusEl.style.color = "var(--text-muted)";
      }
      try {
        const res = await apiFetch(`/api/integrations/${pid}/test`, {
          method: "POST",
          body: JSON.stringify({ api_key: override }),
        });
        if (statusEl) {
          statusEl.textContent = `${res.ok ? "✓" : "✕"} ${res.message}${res.latency_ms ? ` (${res.latency_ms}ms)` : ""}`;
          statusEl.style.color = res.ok ? "var(--low)" : "var(--crit)";
        }
      } catch (err) {
        if (statusEl) {
          statusEl.textContent = `✕ ${err.message}`;
          statusEl.style.color = "var(--crit)";
        }
      }
    });
  });
}

/* ---- Multi-Client Organization Profiles & Relevance Switcher ---- */

function splitCsv(raw) {
  return String(raw || "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
}

async function loadClientProfiles() {
  state.clientProfiles = await apiFetch("/api/profiles");
  try {
    const savedActive = localStorage.getItem(ACTIVE_PROFILE_KEY) || "";
    if (savedActive && state.clientProfiles.some((p) => String(p.id) === String(savedActive))) {
      state.activeProfileId = String(savedActive);
    } else if (state.activeProfileId && !state.clientProfiles.some((p) => String(p.id) === String(state.activeProfileId))) {
      state.activeProfileId = "";
    }
  } catch {
    // ignore storage errors
  }
  renderProfileSwitcher();
  renderProfilesTable();
}

function syncProfileBarState() {
  const hasProfile = Boolean(state.activeProfileId);
  const relWrap = $("relevant-only-wrap");
  if (relWrap) relWrap.classList.toggle("hidden", !hasProfile);
  if (!hasProfile) {
    state.filters.relevant_only = false;
    if ($("filter-relevant-only")) $("filter-relevant-only").checked = false;
  }
  const opsecEl = $("profile-opsec-hint");
  if (opsecEl) {
    if (hasProfile) {
      const p = (state.clientProfiles || []).find((x) => String(x.id) === String(state.activeProfileId));
      const tagCount = p
        ? (p.vendors?.length || 0) + (p.products?.length || 0) + (p.sectors?.length || 0) + (p.domains?.length || 0) + (p.keywords?.length || 0)
        : 0;
      opsecEl.textContent = window.ASTIC_STATIC_MODE
        ? `Browser-local profile (${tagCount} signals · never sent to git)`
        : `Active profile (${tagCount} stack/sector signals)`;
    } else {
      opsecEl.textContent = window.ASTIC_STATIC_MODE
        ? "OPSEC: Custom profiles stay in browser localStorage only"
        : "Switch to a Client Profile to score Relevance alongside Priority";
    }
  }
}

function renderProfileSwitcher() {
  const sel = $("profile-select");
  if (!sel) return;
  const current = String(state.activeProfileId || "");
  sel.innerHTML = [
    `<option value="">Global (Unfiltered)</option>`,
    ...(state.clientProfiles || []).map(
      (p) => `<option value="${p.id}"${String(p.id) === current ? " selected" : ""}>${escapeHtml(p.name)}</option>`
    ),
  ].join("");
  sel.value = current;
  syncProfileBarState();
}

async function openProfilesModal() {
  $("profiles-modal").classList.remove("hidden");
  const label = $("profiles-storage-label");
  const desc = $("profiles-storage-desc");
  if (label && desc) {
    if (window.ASTIC_STATIC_MODE) {
      label.textContent = "OPSEC Mode: Browser-Local Storage";
      desc.textContent = "Profiles are stored only in your browser's localStorage and never uploaded or committed to GitHub. Use Export/Import JSON to move profiles between devices.";
    } else {
      label.textContent = "Server Database Storage";
      desc.textContent = "Profiles are persisted in ASTIC's SQLite database and never included in static GitHub Pages exports.";
    }
  }
  await loadClientProfiles();
}

function resetProfileForm() {
  state.editingProfileId = null;
  $("cp-id").value = "";
  $("profile-form").reset();
  $("profile-form-title").textContent = "Create Client / Org Profile";
  $("btn-save-profile").textContent = "Save Profile";
  $("btn-cancel-profile-edit").classList.add("hidden");
}

function renderProfilesTable() {
  const wrap = $("profiles-list-wrap");
  if (!wrap) return;
  const list = state.clientProfiles || [];
  if (!list.length) {
    wrap.innerHTML = `
      <div class="empty-state" style="padding:24px">
        <p>No Client / Organization profiles yet. Create one on the left (e.g., your stack vendors, products, sector, and watched domains) to score cluster Relevance.</p>
      </div>`;
    return;
  }

  wrap.innerHTML = list
    .map((p) => {
      const isActive = String(state.activeProfileId) === String(p.id);
      const pills = [
        ...(p.vendors || []).map((v) => `<span class="pill">Stack: ${escapeHtml(v)}</span>`),
        ...(p.products || []).map((v) => `<span class="pill pill-cve">Prod: ${escapeHtml(v)}</span>`),
        ...(p.sectors || []).map((v) => `<span class="pill pill-mitre">Sector: ${escapeHtml(v)}</span>`),
        ...(p.countries || []).map((v) => `<span class="pill">Geo: ${escapeHtml(v)}</span>`),
        ...(p.domains || []).map((v) => `<span class="pill pill-actor">${escapeHtml(v)}</span>`),
        ...(p.keywords || []).map((v) => `<span class="pill">${escapeHtml(v)}</span>`),
      ].join("");
      return `
        <div class="profile-list-card${isActive ? " active-profile-card" : ""}">
          <div class="profile-list-head">
            <div>
              <strong>${escapeHtml(p.name)}</strong>
              ${isActive ? `<span class="relevance-badge" style="margin-left:6px">Active</span>` : ""}
              ${p.description ? `<div class="muted-text" style="font-size:12px;margin-top:2px">${escapeHtml(p.description)}</div>` : ""}
            </div>
            <div class="row-actions">
              <button class="btn btn-primary btn-sm" type="button" data-prof-activate="${p.id}">${isActive ? "Deactivate" : "Activate"}</button>
              <button class="btn btn-secondary btn-sm" type="button" data-prof-edit="${p.id}">Edit</button>
              <button class="btn btn-danger btn-sm" type="button" data-prof-del="${p.id}">Del</button>
            </div>
          </div>
          ${pills ? `<div class="entity-row" style="margin-top:8px">${pills}</div>` : ""}
        </div>`;
    })
    .join("");

  wrap.querySelectorAll("button[data-prof-activate]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const pid = String(btn.dataset.profActivate);
      state.activeProfileId = state.activeProfileId === pid ? "" : pid;
      try {
        localStorage.setItem(ACTIVE_PROFILE_KEY, state.activeProfileId);
      } catch {
        // ignore
      }
      renderProfileSwitcher();
      renderProfilesTable();
      await loadClusters();
      showBanner(state.activeProfileId ? "Activated client profile relevance scoring." : "Switched back to Global (Unfiltered) view.");
    });
  });

  wrap.querySelectorAll("button[data-prof-edit]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const pid = Number(btn.dataset.profEdit);
      const prof = (state.clientProfiles || []).find((x) => x.id === pid);
      if (!prof) return;
      state.editingProfileId = pid;
      $("cp-id").value = String(pid);
      $("cp-name").value = prof.name || "";
      $("cp-desc").value = prof.description || "";
      $("cp-vendors").value = (prof.vendors || []).join(", ");
      $("cp-products").value = (prof.products || []).join(", ");
      $("cp-sectors").value = (prof.sectors || []).join(", ");
      $("cp-countries").value = (prof.countries || []).join(", ");
      $("cp-domains").value = (prof.domains || []).join(", ");
      $("cp-keywords").value = (prof.keywords || []).join(", ");
      $("profile-form-title").textContent = `Edit Profile: ${prof.name}`;
      $("btn-save-profile").textContent = "Update Profile";
      $("btn-cancel-profile-edit").classList.remove("hidden");
    });
  });

  wrap.querySelectorAll("button[data-prof-del]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const pid = Number(btn.dataset.profDel);
      await apiFetch(`/api/profiles/${pid}`, { method: "DELETE" });
      if (String(state.activeProfileId) === String(pid)) {
        state.activeProfileId = "";
        try {
          localStorage.setItem(ACTIVE_PROFILE_KEY, "");
        } catch {
          // ignore
        }
      }
      resetProfileForm();
      await loadClientProfiles();
      await loadClusters();
      showBanner("Deleted client profile.");
    });
  });
}

async function handleProfileSubmit(e) {
  e.preventDefault();
  const payload = {
    name: $("cp-name").value.trim(),
    description: $("cp-desc").value.trim(),
    vendors: splitCsv($("cp-vendors").value),
    products: splitCsv($("cp-products").value),
    sectors: splitCsv($("cp-sectors").value),
    countries: splitCsv($("cp-countries").value),
    domains: splitCsv($("cp-domains").value),
    keywords: splitCsv($("cp-keywords").value),
  };
  try {
    let saved;
    if (state.editingProfileId) {
      saved = await apiFetch(`/api/profiles/${state.editingProfileId}`, {
        method: "PUT",
        body: JSON.stringify(payload),
      });
      showBanner(`Updated profile "${saved.name}".`);
    } else {
      saved = await apiFetch("/api/profiles", {
        method: "POST",
        body: JSON.stringify(payload),
      });
      state.activeProfileId = String(saved.id);
      try {
        localStorage.setItem(ACTIVE_PROFILE_KEY, state.activeProfileId);
      } catch {
        // ignore
      }
      showBanner(`Created and activated profile "${saved.name}".`);
    }
    resetProfileForm();
    await loadClientProfiles();
    await loadClusters();
  } catch (err) {
    showBanner(`Profile error: ${err.message}`, true);
  }
}

function handleExportProfiles() {
  const payload = JSON.stringify(state.clientProfiles || [], null, 2);
  const blob = new Blob([payload], { type: "application/json;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `astic-client-profiles-${new Date().toISOString().slice(0, 10)}.json`;
  a.click();
  URL.revokeObjectURL(url);
  showBanner(`Exported ${(state.clientProfiles || []).length} client profile(s) to JSON.`);
}

async function handleImportProfiles(e) {
  const file = e.target.files?.[0];
  if (!file) return;
  try {
    const raw = await file.text();
    const parsed = JSON.parse(raw);
    const arr = Array.isArray(parsed) ? parsed : [parsed];
    let imported = 0;
    for (const item of arr) {
      if (!item || !item.name) continue;
      try {
        await apiFetch("/api/profiles", {
          method: "POST",
          body: JSON.stringify({
            name: String(item.name).trim(),
            description: String(item.description || "").trim(),
            vendors: Array.isArray(item.vendors) ? item.vendors : [],
            products: Array.isArray(item.products) ? item.products : [],
            sectors: Array.isArray(item.sectors) ? item.sectors : [],
            countries: Array.isArray(item.countries) ? item.countries : [],
            domains: Array.isArray(item.domains) ? item.domains : [],
            keywords: Array.isArray(item.keywords) ? item.keywords : [],
          }),
        });
        imported += 1;
      } catch {
        // skip duplicate names
      }
    }
    e.target.value = "";
    await loadClientProfiles();
    await loadClusters();
    showBanner(`Imported ${imported} client profile(s).`);
  } catch (err) {
    showBanner(`Import failed: ${err.message}`, true);
  }
}

/* ---- CISA KEV Catalog Modal ---- */

let kevCatalogCache = { total_kev: 0, cves: [], bulletins: [] };

async function openKevModal() {
  $("kev-modal").classList.remove("hidden");
  await loadKevCatalog();
}

async function loadKevCatalog() {
  const sort = $("kev-sort")?.value || "recent";
  kevCatalogCache = await apiFetch(`/api/kev?sort=${encodeURIComponent(sort)}&limit=250`);
  renderKevCatalog();
}

function renderKevCatalog() {
  const bulletinsSec = $("kev-bulletins-section");
  const bulletinsList = $("kev-bulletins-list");
  const bulletins = kevCatalogCache.bulletins || [];
  if (bulletins.length && bulletinsSec && bulletinsList) {
    bulletinsSec.classList.remove("hidden");
    bulletinsList.innerHTML = bulletins
      .slice(0, 6)
      .map(
        (b) => `
        <div class="kev-bulletin-card">
          <a class="kev-bulletin-title" href="${escapeHtml(b.url)}" target="_blank" rel="noopener noreferrer">${escapeHtml(b.title)}</a>
          <div class="mono-meta">
            ${escapeHtml(formatShortDate(b.published_at))} • ${(b.cves || []).length} ${(b.cves || []).length === 1 ? "CVE" : "CVEs"} referenced
          </div>
        </div>`
      )
      .join("");
  } else if (bulletinsSec) {
    bulletinsSec.classList.add("hidden");
  }

  const q = ($("kev-search")?.value || "").trim().toLowerCase();
  const ransomOnly = Boolean($("kev-ransomware-only")?.checked);
  const items = (kevCatalogCache.cves || []).filter((c) => {
    if (ransomOnly && String(c.kev_ransomware_use || "").toLowerCase() !== "known") return false;
    if (!q) return true;
    return [c.cve_id, c.vuln_name, c.description, c.kev_date_added, c.kev_due_date, c.cluster_title]
      .filter(Boolean)
      .join(" ")
      .toLowerCase()
      .includes(q);
  });

  const countEl = $("kev-count-summary");
  if (countEl) {
    countEl.textContent = `Showing ${items.length} of ${kevCatalogCache.total_kev || items.length} CISA KEV catalog vulnerabilities`;
  }

  const wrap = $("kev-table-wrap");
  if (!wrap) return;
  if (!items.length) {
    wrap.innerHTML = `<div class="empty-state" style="padding:28px"><p>No CISA KEV entries match your current filter.</p></div>`;
    return;
  }

  wrap.innerHTML = `
    <table class="data-table">
      <thead>
        <tr>
          <th>CVE / Vulnerability</th>
          <th>Date Added</th>
          <th>Due Date</th>
          <th>Ransomware</th>
          <th>CVSS / EPSS</th>
          <th>Links</th>
        </tr>
      </thead>
      <tbody>
        ${items
          .map((c) => {
            const cvss = c.cvss_score !== null && c.cvss_score !== undefined ? c.cvss_score.toFixed(1) : "—";
            const epss = c.epss_score !== null && c.epss_score !== undefined ? `${(c.epss_score * 100).toFixed(1)}%` : "—";
            const isRansom = String(c.kev_ransomware_use || "").toLowerCase() === "known";
            const cisaUrl = `https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=${encodeURIComponent(c.cve_id)}`;
            return `
              <tr>
                <td>
                  <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap">
                    <span class="pill pill-cve">${escapeHtml(c.cve_id)}</span>
                    ${c.vuln_name ? `<strong style="font-size:12.5px;color:var(--text-primary)">${escapeHtml(c.vuln_name)}</strong>` : ""}
                  </div>
                  ${c.description ? `<div class="muted-text" style="margin-top:4px;font-size:11.5px;max-width:460px">${escapeHtml(c.description.slice(0, 180))}${c.description.length > 180 ? "…" : ""}</div>` : ""}
                </td>
                <td class="mono-meta" style="white-space:nowrap">${escapeHtml(c.kev_date_added || "—")}</td>
                <td class="mono-meta" style="white-space:nowrap">${escapeHtml(c.kev_due_date || "—")}</td>
                <td>
                  ${isRansom ? `<span class="kev-pill">KNOWN</span>` : `<span class="muted-text">${escapeHtml(c.kev_ransomware_use || "Unknown")}</span>`}
                </td>
                <td class="mono-meta" style="white-space:nowrap">
                  <div>CVSS ${escapeHtml(cvss)}</div>
                  <div>EPSS ${escapeHtml(epss)}</div>
                </td>
                <td style="white-space:nowrap">
                  <div style="display:flex;gap:6px;flex-wrap:wrap">
                    <a class="btn btn-ghost btn-sm" href="${cisaUrl}" target="_blank" rel="noopener noreferrer">CISA ↗</a>
                    ${c.cluster_id ? `<button class="btn btn-secondary btn-sm" type="button" data-kev-cluster="${c.cluster_id}">Cluster →</button>` : ""}
                  </div>
                </td>
              </tr>`;
          })
          .join("")}
      </tbody>
    </table>`;

  wrap.querySelectorAll("button[data-kev-cluster]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const cid = Number(btn.dataset.kevCluster);
      $("kev-modal").classList.add("hidden");
      openClusterDrawer(cid);
    });
  });
}

async function bootstrapApp() {
  const qs = new URLSearchParams(window.location.search);
  const urlError = qs.get("auth_error") || "";
  const urlMfaChallenge = qs.get("mfa_challenge");
  if (urlMfaChallenge) {
    state.mfaChallengeToken = urlMfaChallenge;
  }

  state.authProviders = await apiFetch("/api/auth/providers");
  if (!state.authProviders.auth_enabled) {
    if (window.ASTIC_STATIC_MODE) {
      const sub = document.querySelector("#app .brand-subtitle");
      const modeLabel = window.ASTIC_SITE_META?.source_mode === "demo" ? "Sample Snapshot" : "Live Feed Snapshot";
      if (sub) {
        sub.textContent = `Static Snapshot · ${modeLabel}`;
        sub.title = `Built at ${window.ASTIC_SITE_META?.generated_at || "unknown"} via GitHub Actions`;
      }
      const ingestBtn = $("btn-ingest");
      if (ingestBtn) {
        ingestBtn.textContent = "Reload Snapshot";
        ingestBtn.title = "GitHub Actions automatically updates live feeds every 6 hours";
      }
      const seedBtn = $("btn-seed-demo");
      if (seedBtn) seedBtn.classList.add("hidden");
    }
    showAppShell();
    await loadAll();
    return;
  }

  try {
    const me = await apiFetch("/api/auth/me");
    state.currentUser = me.user;
    state.currentSession = me.session;
    showAppShell();
    await loadAll();
  } catch {
    showAuthGate(urlError);
  }
}

wireEvents();
bootstrapApp();

import type {
  AlertEvent,
  AlertRule,
  BriefingResponse,
  Cluster,
  SchedulerStatus,
  Source,
  SourcePayload,
  Stats,
} from "./types";

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, {
    headers: { "Content-Type": "application/json", ...(init?.headers ?? {}) },
    ...init,
  });
  if (res.status === 204) return undefined as T;
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.detail || `HTTP ${res.status}`);
  }
  return data as T;
}

export const api = {
  getStats: () => request<Stats>("/api/stats"),
  getClusters: (params: Record<string, string>) => {
    const qs = new URLSearchParams(
      Object.entries(params).filter(([, v]) => v !== "" && v !== undefined)
    ).toString();
    return request<Cluster[]>(`/api/clusters${qs ? `?${qs}` : ""}`);
  },
  getCluster: (id: number) => request<Cluster>(`/api/clusters/${id}`),
  getSources: () => request<Source[]>("/api/sources"),
  createSource: (payload: SourcePayload) =>
    request<Source>("/api/sources", { method: "POST", body: JSON.stringify(payload) }),
  updateSource: (id: number, payload: Partial<SourcePayload>) =>
    request<Source>(`/api/sources/${id}`, { method: "PUT", body: JSON.stringify(payload) }),
  deleteSource: (id: number) => request<void>(`/api/sources/${id}`, { method: "DELETE" }),
  testFeed: (url: string, feed_type: string) =>
    request<{ ok: boolean; title?: string; entry_count: number; error?: string }>(
      "/api/sources/test",
      { method: "POST", body: JSON.stringify({ url, feed_type }) }
    ),
  resetDefaultSources: () =>
    request<{ added: number }>("/api/sources/reset-defaults", { method: "POST" }),
  ingest: () =>
    request<{
      sources_processed: number;
      sources_succeeded: number;
      sources_failed: number;
      new_articles: number;
      cves_enriched: number;
      clusters_built: number;
      duration_seconds: number;
    }>("/api/ingest", { method: "POST", body: JSON.stringify({}) }),
  seedDemo: () =>
    request<{ articles_seeded: number; cves_seeded: number; clusters_built: number }>(
      "/api/demo/seed",
      { method: "POST" }
    ),
  getDigest: (
    cadence: "daily" | "trend_3d" | "weekly",
    params: { format: "markdown" | "html" | "json"; min_score: number; kev_only: boolean; limit: number }
  ) => {
    const qs = new URLSearchParams({
      format: params.format,
      min_score: String(params.min_score),
      kev_only: String(params.kev_only),
      limit: String(params.limit),
    }).toString();
    return request<BriefingResponse>(`/api/digests/${cadence}?${qs}`);
  },
  generateBriefing: (payload: {
    cadence?: "daily" | "trend_3d" | "weekly";
    hours: number;
    min_score: number;
    format: "markdown" | "html" | "json";
    kev_only: boolean;
    limit: number;
  }) =>
    request<BriefingResponse>("/api/briefing", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  getScheduler: () => request<SchedulerStatus>("/api/scheduler"),
  startScheduler: () => request<SchedulerStatus>("/api/scheduler/start", { method: "POST" }),
  stopScheduler: () => request<SchedulerStatus>("/api/scheduler/stop", { method: "POST" }),
  runDuePoll: (force = false) =>
    request<{ ran: boolean; summary: string }>(`/api/scheduler/run-due?force=${force}`, {
      method: "POST",
    }),
  getAlertRules: () => request<AlertRule[]>("/api/alerts/rules"),
  createAlertRule: (payload: Partial<AlertRule>) =>
    request<AlertRule>("/api/alerts/rules", { method: "POST", body: JSON.stringify(payload) }),
  updateAlertRule: (id: number, payload: Partial<AlertRule>) =>
    request<AlertRule>(`/api/alerts/rules/${id}`, { method: "PUT", body: JSON.stringify(payload) }),
  deleteAlertRule: (id: number) => request<void>(`/api/alerts/rules/${id}`, { method: "DELETE" }),
  evaluateAlerts: (notify = false) =>
    request<{ rules_evaluated: number; new_alerts: number }>("/api/alerts/evaluate", {
      method: "POST",
      body: JSON.stringify({ notify }),
    }),
  getAlertEvents: () => request<AlertEvent[]>("/api/alerts/events?limit=100"),
  ackAlertEvent: (id: number) => request<{ acknowledged: boolean }>(`/api/alerts/events/${id}/ack`, { method: "POST" }),
  ackAllAlerts: () => request<{ acknowledged_count: number }>("/api/alerts/events/ack-all", { method: "POST" }),
  mispExportUrl: (params: { cluster_id?: number; hours?: number; min_score?: number; kev_only?: boolean }) => {
    const qs = new URLSearchParams({ download: "true" });
    if (params.cluster_id != null) qs.set("cluster_id", String(params.cluster_id));
    if (params.hours != null) qs.set("hours", String(params.hours));
    if (params.min_score != null) qs.set("min_score", String(params.min_score));
    if (params.kev_only) qs.set("kev_only", "true");
    return `/api/export/misp?${qs.toString()}`;
  },
};

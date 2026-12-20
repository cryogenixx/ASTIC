export type SourceCategory =
  | "cve_kev"
  | "vendor_advisory"
  | "adversary_campaign"
  | "detection_content"
  | "supply_chain"
  | "gov_bulletin"
  | "tradecraft"
  | "news";

export type FeedType = "rss" | "cisa_kev_json";

export type ExploitMaturity =
  | "weaponized_kev"
  | "active_exploitation"
  | "poc_available"
  | "unproven"
  | "unknown";

export type SeverityTier = "critical" | "high" | "medium" | "low" | "info";

export const CATEGORY_LABELS: Record<SourceCategory, string> = {
  cve_kev: "CVE & KEV Releases",
  vendor_advisory: "Vendor Advisories",
  adversary_campaign: "Adversary Campaigns",
  detection_content: "Detection Content",
  supply_chain: "Supply Chain & OSS",
  gov_bulletin: "Gov & CERT Bulletins",
  tradecraft: "Tradecraft & Research",
  news: "Cybersecurity News",
};

export const MATURITY_LABELS: Record<ExploitMaturity, string> = {
  weaponized_kev: "Weaponized (CISA KEV)",
  active_exploitation: "Active Exploitation",
  poc_available: "PoC Observed",
  unproven: "Unproven",
  unknown: "Unknown",
};

export interface Source {
  id: number;
  name: string;
  url: string;
  category: SourceCategory;
  feed_type: FeedType;
  enabled: boolean;
  trust_weight: number;
  poll_interval_minutes: number;
  tags: string[];
  last_fetched_at?: string | null;
  last_status?: string | null;
  last_error?: string | null;
  article_count: number;
  created_at: string;
}

export interface SourcePayload {
  name: string;
  url: string;
  category: SourceCategory;
  feed_type: FeedType;
  enabled: boolean;
  trust_weight: number;
  poll_interval_minutes: number;
  tags: string[];
}

export interface CveEnrichment {
  cve_id: string;
  cvss_score?: number | null;
  cvss_version?: string | null;
  cvss_severity?: string | null;
  cvss_vector?: string | null;
  epss_score?: number | null;
  epss_percentile?: number | null;
  in_kev: boolean;
  kev_date_added?: string | null;
  kev_due_date?: string | null;
  kev_ransomware_use?: string | null;
  exploit_maturity: ExploitMaturity;
  cwe_ids: string[];
  attack_vector?: string | null;
  description?: string | null;
  poc_references: string[];
}

export interface Article {
  id: number;
  source_id: number;
  source_name: string;
  source_category: SourceCategory;
  title: string;
  url: string;
  summary: string;
  published_at: string;
  cves: string[];
  mitre_techniques: string[];
  attack_vectors: string[];
  threat_actors: string[];
  vendors: string[];
}

export interface Cluster {
  id: number;
  cluster_key: string;
  title: string;
  summary: string;
  primary_attack_vector: string;
  attack_vectors: string[];
  categories: SourceCategory[];
  cves: string[];
  cve_details: CveEnrichment[];
  mitre_techniques: string[];
  threat_actors: string[];
  vendors: string[];
  max_cvss?: number | null;
  max_epss?: number | null;
  has_kev: boolean;
  exploit_maturity: ExploitMaturity;
  priority_score: number;
  severity_tier: SeverityTier;
  article_count: number;
  source_count: number;
  clustering_method: string;
  first_seen: string;
  last_seen: string;
  articles: Article[];
}

export interface Stats {
  total_sources: number;
  enabled_sources: number;
  total_articles: number;
  total_clusters: number;
  total_cves: number;
  kev_clusters: number;
  critical_clusters: number;
  high_clusters: number;
  alert_rules_count: number;
  unacknowledged_alerts: number;
  by_category: Record<string, number>;
  by_attack_vector: Record<string, number>;
  last_ingest_at?: string | null;
}

export interface AlertRule {
  id: number;
  name: string;
  description: string;
  enabled: boolean;
  keywords: string[];
  vendors: string[];
  attack_vectors: string[];
  categories: SourceCategory[];
  threat_actors: string[];
  exploit_maturities: ExploitMaturity[];
  min_priority?: number | null;
  min_cvss?: number | null;
  min_epss?: number | null;
  kev_only: boolean;
  webhook_url?: string | null;
  email_to: string[];
  trigger_count: number;
  last_triggered_at?: string | null;
  created_at: string;
}

export interface AlertEvent {
  id: number;
  rule_id: number;
  rule_name: string;
  cluster_id?: number | null;
  cluster_key: string;
  cluster_title: string;
  primary_attack_vector: string;
  severity_tier: SeverityTier;
  priority_score: number;
  max_cvss?: number | null;
  max_epss?: number | null;
  has_kev: boolean;
  cves: string[];
  matched_reasons: string[];
  acknowledged: boolean;
  notified: boolean;
  created_at: string;
}

export interface SchedulerStatus {
  running: boolean;
  enabled: boolean;
  check_interval_seconds: number;
  total_runs: number;
  last_tick_at?: string | null;
  last_poll_at?: string | null;
  last_poll_summary?: string | null;
  due_source_count: number;
}

export type DigestCadence = "daily" | "trend_3d" | "weekly";

export interface TrendItem {
  name: string;
  current_count: number;
  previous_count: number;
  delta: number;
  direction: "new" | "rising" | "steady" | "cooling";
}

export interface DigestAnalytics {
  cadence: DigestCadence;
  title: string;
  subtitle: string;
  window_hours: number;
  current_clusters: number;
  previous_clusters: number;
  cluster_delta: number;
  current_articles: number;
  previous_articles: number;
  article_delta: number;
  current_kev: number;
  previous_kev: number;
  kev_delta: number;
  current_critical: number;
  previous_critical: number;
  critical_delta: number;
  current_high: number;
  avg_priority: number;
  trending_vectors: TrendItem[];
  trending_vendors: TrendItem[];
  trending_actors: TrendItem[];
  highlights: string[];
}

export interface BriefingResponse {
  generated_at: string;
  cadence: DigestCadence;
  title: string;
  window_hours: number;
  cluster_count: number;
  kev_count: number;
  critical_count: number;
  format: "markdown" | "html" | "json";
  content: string;
  html_content: string;
  analytics?: DigestAnalytics | null;
}

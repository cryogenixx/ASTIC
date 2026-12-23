from __future__ import annotations

import html as html_lib
import json
import smtplib
from collections import Counter
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage

import urllib3

from .config import settings
from .database import Database, utc_now_iso
from .models import (
    BriefingOut,
    BriefingRequest,
    CADENCE_HOURS,
    CADENCE_META,
    CATEGORY_LABELS,
    ClusterOut,
    DigestAnalytics,
    DigestCadence,
    EXPLOIT_MATURITY_LABELS,
    TrendItem,
)


def resolve_cadence_and_hours(cadence: DigestCadence | None, hours: int) -> tuple[DigestCadence, int]:
    if cadence in CADENCE_HOURS:
        return cadence, CADENCE_HOURS[cadence]
    if hours == 24:
        return "daily", 24
    if hours == 72:
        return "trend_3d", 72
    if hours == 168:
        return "weekly", 168
    return "custom", hours


def _build_trend_items(
    current_counts: Counter[str],
    previous_counts: Counter[str],
    *,
    limit: int = 8,
    label_map: dict[str, str] | None = None,
) -> list[TrendItem]:
    items: list[TrendItem] = []
    for key, curr in current_counts.most_common(limit):
        prev = previous_counts.get(key, 0)
        delta = curr - prev
        if prev == 0 and curr > 0:
            direction = "new"
        elif delta > 0:
            direction = "rising"
        elif delta < 0:
            direction = "cooling"
        else:
            direction = "steady"
        items.append(
            TrendItem(
                name=(label_map.get(key, key) if label_map else key),
                current_count=curr,
                previous_count=prev,
                delta=delta,
                direction=direction,  # type: ignore[arg-type]
            )
        )
    return items


def _fmt_delta(delta: int) -> str:
    if delta > 0:
        return f"+{delta}"
    return str(delta)


def compute_digest_analytics(
    current_clusters: list[ClusterOut],
    previous_clusters: list[ClusterOut],
    *,
    cadence: DigestCadence,
    window_hours: int,
) -> DigestAnalytics:
    meta = CADENCE_META.get(cadence, CADENCE_META["custom"])

    curr_kev = sum(1 for c in current_clusters if c.has_kev)
    prev_kev = sum(1 for c in previous_clusters if c.has_kev)
    curr_crit = sum(1 for c in current_clusters if c.severity_tier == "critical")
    prev_crit = sum(1 for c in previous_clusters if c.severity_tier == "critical")
    curr_high = sum(1 for c in current_clusters if c.severity_tier == "high")
    curr_articles = sum(c.article_count for c in current_clusters)
    prev_articles = sum(c.article_count for c in previous_clusters)

    cvss_vals = [c.max_cvss for c in current_clusters if c.max_cvss is not None]
    epss_vals = [c.max_epss for c in current_clusters if c.max_epss is not None]
    avg_priority = (
        round(sum(c.priority_score for c in current_clusters) / len(current_clusters), 1)
        if current_clusters
        else 0.0
    )

    curr_vec = Counter(c.primary_attack_vector for c in current_clusters)
    prev_vec = Counter(c.primary_attack_vector for c in previous_clusters)

    curr_cat: Counter[str] = Counter()
    prev_cat: Counter[str] = Counter()
    for c in current_clusters:
        for cat in c.categories:
            curr_cat[cat] += 1
    for c in previous_clusters:
        for cat in c.categories:
            prev_cat[cat] += 1

    curr_vendors = Counter(v for c in current_clusters for v in c.vendors)
    prev_vendors = Counter(v for c in previous_clusters for v in c.vendors)

    curr_actors = Counter(a for c in current_clusters for a in c.threat_actors)
    prev_actors = Counter(a for c in previous_clusters for a in c.threat_actors)

    trending_vectors = _build_trend_items(curr_vec, prev_vec, limit=8)
    trending_categories = _build_trend_items(curr_cat, prev_cat, limit=8, label_map=CATEGORY_LABELS)
    trending_vendors = _build_trend_items(curr_vendors, prev_vendors, limit=8)
    trending_actors = _build_trend_items(curr_actors, prev_actors, limit=6)

    highlights: list[str] = []
    if current_clusters:
        top = current_clusters[0]
        highlights.append(
            f"Top priority threat: {top.title} (Priority {top.priority_score:.0f}/100, {top.source_count} sources)."
        )
    if curr_kev:
        kev_cves = sorted({cid for c in current_clusters if c.has_kev for cid in c.cves})
        cve_preview = ", ".join(kev_cves[:4]) if kev_cves else f"{curr_kev} cluster(s)"
        highlights.append(
            f"CISA KEV activity: {curr_kev} weaponized cluster(s) ({_fmt_delta(curr_kev - prev_kev)} vs prior window) — {cve_preview}."
        )
    if trending_vectors:
        lead_vec = trending_vectors[0]
        highlights.append(
            f"Leading attack vector: {lead_vec.name} ({lead_vec.current_count} cluster(s), {lead_vec.direction.upper()} {_fmt_delta(lead_vec.delta)} vs prior period)."
        )
    if trending_actors:
        actor_names = ", ".join(a.name for a in trending_actors[:5])
        highlights.append(f"Active threat actors / malware observed: {actor_names}.")
    if cadence in ("trend_3d", "weekly") and trending_vendors:
        vendor_names = ", ".join(f"{v.name} ({v.current_count})" for v in trending_vendors[:3])
        highlights.append(f"Most targeted vendors / ecosystems: {vendor_names}.")

    return DigestAnalytics(
        cadence=cadence,
        title=meta["title"],
        subtitle=meta["subtitle"],
        window_hours=window_hours,
        current_clusters=len(current_clusters),
        previous_clusters=len(previous_clusters),
        cluster_delta=len(current_clusters) - len(previous_clusters),
        current_articles=curr_articles,
        previous_articles=prev_articles,
        article_delta=curr_articles - prev_articles,
        current_kev=curr_kev,
        previous_kev=prev_kev,
        kev_delta=curr_kev - prev_kev,
        current_critical=curr_crit,
        previous_critical=prev_crit,
        critical_delta=curr_crit - prev_crit,
        current_high=curr_high,
        avg_priority=avg_priority,
        max_cvss=max(cvss_vals) if cvss_vals else None,
        max_epss=max(epss_vals) if epss_vals else None,
        trending_vectors=trending_vectors,
        trending_categories=trending_categories,
        trending_vendors=trending_vendors,
        trending_actors=trending_actors,
        highlights=highlights,
    )


def _format_scores(c: ClusterOut) -> str:
    parts: list[str] = [f"Priority **{c.priority_score:.0f}/100**"]
    if c.max_cvss is not None:
        parts.append(f"CVSS **{c.max_cvss:.1f}**")
    if c.max_epss is not None:
        parts.append(f"EPSS **{c.max_epss * 100:.1f}%**")
    if c.has_kev:
        parts.append("**CISA KEV**")
    parts.append(f"Exploit Maturity: **{EXPLOIT_MATURITY_LABELS.get(c.exploit_maturity, c.exploit_maturity)}**")
    return " | ".join(parts)


def render_markdown_briefing(
    clusters: list[ClusterOut],
    *,
    window_hours: int,
    analytics: DigestAnalytics | None = None,
) -> str:
    now_str = utc_now_iso()
    title = analytics.title if analytics else "ASTIC Cybersecurity Intelligence Briefing"
    subtitle = analytics.subtitle if analytics else ""
    kev_count = analytics.current_kev if analytics else sum(1 for c in clusters if c.has_kev)
    critical_count = (
        analytics.current_critical
        if analytics
        else sum(1 for c in clusters if c.severity_tier == "critical")
    )
    high_count = (
        analytics.current_high if analytics else sum(1 for c in clusters if c.severity_tier == "high")
    )

    lines: list[str] = [
        f"# {title}",
        "",
    ]
    if subtitle:
        lines.extend([f"_{subtitle}_", ""])

    delta_note = ""
    if analytics:
        delta_note = (
            f" (vs prior {window_hours}h: clusters {_fmt_delta(analytics.cluster_delta)}, "
            f"critical {_fmt_delta(analytics.critical_delta)}, KEV {_fmt_delta(analytics.kev_delta)})"
        )

    lines.extend(
        [
            f"- **Generated (UTC):** `{now_str}`",
            f"- **Lookback Window:** Last {window_hours} hours",
            f"- **Correlated Threat Clusters:** {len(clusters)} ({critical_count} Critical, {high_count} High, {kev_count} CISA KEV){delta_note}",
            "",
        ]
    )

    if analytics and analytics.highlights:
        lines.append("## Key Takeaways")
        lines.append("")
        for h in analytics.highlights:
            lines.append(f"- {h}")
        lines.append("")

    if analytics and analytics.trending_vectors:
        lines.extend(
            [
                "## Attack Vector & Threat Velocity",
                "",
                "| Attack Vector | Current | Prior Period | Delta | Trend |",
                "| :--- | :---: | :---: | :---: | :--- |",
            ]
        )
        for v in analytics.trending_vectors:
            lines.append(
                f"| {v.name} | {v.current_count} | {v.previous_count} | {_fmt_delta(v.delta)} | **{v.direction.upper()}** |"
            )
        lines.append("")

    if analytics and (analytics.trending_vendors or analytics.trending_actors):
        if analytics.trending_vendors:
            v_str = ", ".join(
                f"**{v.name}** ({v.current_count}, {_fmt_delta(v.delta)})"
                for v in analytics.trending_vendors[:6]
            )
            lines.append(f"- **Top Targeted Vendors / Platforms:** {v_str}")
        if analytics.trending_actors:
            a_str = ", ".join(
                f"**{a.name}** ({a.current_count})"
                for a in analytics.trending_actors[:6]
            )
            lines.append(f"- **Active Threat Actors / Malware:** {a_str}")
        lines.append("")

    lines.extend(["---", ""])

    if not clusters:
        lines.extend(["_No threat clusters matched the selected digest criteria._", ""])
    else:
        lines.extend(
            [
                "## Executive Triage Matrix",
                "",
                "| Tier | Score | Cluster | Attack Vector | CVSS | EPSS | Exploit Maturity | Sources |",
                "| :--- | :---: | :--- | :--- | :---: | :---: | :--- | :---: |",
            ]
        )
        for c in clusters:
            cvss_str = f"{c.max_cvss:.1f}" if c.max_cvss is not None else "—"
            epss_str = f"{c.max_epss * 100:.1f}%" if c.max_epss is not None else "—"
            mat_str = EXPLOIT_MATURITY_LABELS.get(c.exploit_maturity, c.exploit_maturity)
            title_safe = c.title.replace("|", "\\|")
            lines.append(
                f"| **{c.severity_tier.upper()}** | {c.priority_score:.0f} | {title_safe} | "
                f"{c.primary_attack_vector} | {cvss_str} | {epss_str} | {mat_str} | {c.source_count} |"
            )

        lines.extend(["", "## Detailed Threat Clusters", ""])
        for idx, c in enumerate(clusters, 1):
            cats = ", ".join(CATEGORY_LABELS.get(cat, cat) for cat in c.categories)
            lines.append(f"### {idx}. [{c.severity_tier.upper()}] {c.title}")
            lines.append("")
            lines.append(f"> {_format_scores(c)}")
            lines.append("")
            lines.append(f"- **Primary Attack Vector:** {c.primary_attack_vector}")
            lines.append(f"- **Categories:** {cats}")
            if c.cves:
                lines.append(f"- **CVEs:** {', '.join(f'`{cid}`' for cid in c.cves)}")
            if c.mitre_techniques:
                lines.append(f"- **MITRE ATT&CK:** {', '.join(f'`{t}`' for t in c.mitre_techniques)}")
            if c.vendors:
                lines.append(f"- **Vendors / Platforms:** {', '.join(c.vendors)}")
            if c.threat_actors:
                lines.append(f"- **Threat Actors / Malware:** {', '.join(c.threat_actors)}")
            lines.append("")
            lines.append(c.summary)
            lines.append("")
            if c.articles:
                lines.append("**Corroborating Sources:**")
                for art in c.articles[:6]:
                    lines.append(f"- [{art.source_name}] [{art.title}]({art.url}) ({art.published_at[:10]})")
                lines.append("")

    if analytics and (analytics.unhealthy_sources or analytics.stale_sources):
        lines.extend(["---", "", "## Feed Health & Staleness Watch", ""])
        for u in analytics.unhealthy_sources:
            err_note = f" — `{u['error'][:100]}`" if u.get("error") else ""
            lines.append(
                f"- **[Grade {u['grade']}] {u['name']}**: {u['freshness']} "
                f"({u.get('consecutive_failures', 0)} consecutive failure(s)){err_note}"
            )
        for st in analytics.stale_sources:
            last_dt = (st.get("last_new_item_at") or "unknown")[:10]
            lines.append(
                f"- **[Stale • Grade {st['grade']}] {st['name']}**: No new items since `{last_dt}`"
            )
        lines.append("")

    return "\n".join(lines).strip() + "\n"


def render_html_email_briefing(
    clusters: list[ClusterOut],
    *,
    window_hours: int,
    analytics: DigestAnalytics,
) -> str:
    """Render an email-ready HTML digest with inline CSS for Gmail, Outlook, and Apple Mail."""
    esc = html_lib.escape
    tier_bg = {
        "critical": "#fde8ea",
        "high": "#fef3e2",
        "medium": "#e6f2fc",
        "low": "#e4f6ee",
        "info": "#eef1f4",
    }
    tier_fg = {
        "critical": "#b91c2c",
        "high": "#b45309",
        "medium": "#0369a1",
        "low": "#047857",
        "info": "#475569",
    }

    highlights_html = "".join(
        f'<li style="margin:0 0 6px;color:#1e293b;font-size:14px;line-height:1.5;">{esc(h)}</li>'
        for h in analytics.highlights
    )

    vector_rows = "".join(
        f"""
        <tr>
          <td style="padding:7px 10px;border-bottom:1px solid #e2e8f0;font-weight:600;color:#0f172a;font-size:13px;">{esc(v.name)}</td>
          <td style="padding:7px 10px;border-bottom:1px solid #e2e8f0;text-align:center;font-family:monospace;font-size:13px;">{v.current_count}</td>
          <td style="padding:7px 10px;border-bottom:1px solid #e2e8f0;text-align:center;font-family:monospace;font-size:13px;color:#64748b;">{v.previous_count}</td>
          <td style="padding:7px 10px;border-bottom:1px solid #e2e8f0;text-align:center;font-family:monospace;font-size:12px;font-weight:700;color:{'#b91c2c' if v.delta > 0 else '#047857' if v.delta < 0 else '#475569'};">{esc(_fmt_delta(v.delta))} ({esc(v.direction.upper())})</td>
        </tr>"""
        for v in analytics.trending_vectors[:6]
    )

    cluster_cards = []
    for c in clusters:
        bg = tier_bg.get(c.severity_tier, "#eef1f4")
        fg = tier_fg.get(c.severity_tier, "#334155")
        cvss = f"{c.max_cvss:.1f}" if c.max_cvss is not None else "—"
        epss = f"{c.max_epss * 100:.1f}%" if c.max_epss is not None else "—"
        mat = EXPLOIT_MATURITY_LABELS.get(c.exploit_maturity, c.exploit_maturity)
        kev_badge = (
            '<span style="display:inline-block;padding:2px 7px;border-radius:4px;background:#b91c2c;color:#ffffff;font-family:monospace;font-size:11px;font-weight:700;margin-left:6px;">CISA KEV</span>'
            if c.has_kev
            else ""
        )
        cves_html = "".join(
            f'<span style="display:inline-block;padding:2px 6px;margin:2px 4px 2px 0;border-radius:4px;background:#f1f5f9;border:1px solid #cbd5e1;font-family:monospace;font-size:11px;color:#0f172a;">{esc(cid)}</span>'
            for cid in c.cves[:5]
        )
        links_html = "".join(
            f'<li style="margin:0 0 4px;font-size:12.5px;color:#334155;"><strong>{esc(a.source_name)}:</strong> <a href="{esc(a.url)}" style="color:#0f766e;text-decoration:none;">{esc(a.title)}</a></li>'
            for a in c.articles[:4]
        )
        cluster_cards.append(
            f"""
            <div style="margin:0 0 14px;padding:16px;border:1px solid #dbe2ea;border-radius:8px;background:#ffffff;">
              <div style="margin-bottom:6px;">
                <span style="display:inline-block;padding:2px 8px;border-radius:4px;background:{bg};color:{fg};font-family:monospace;font-size:11px;font-weight:700;">{esc(c.severity_tier.upper())} • {c.priority_score:.0f}/100</span>
                <span style="display:inline-block;padding:2px 8px;border-radius:4px;background:#f1f5f9;color:#334155;font-size:11.5px;font-weight:600;margin-left:6px;">{esc(c.primary_attack_vector)}</span>
                {kev_badge}
              </div>
              <h3 style="margin:6px 0;font-size:15.5px;color:#0f172a;line-height:1.35;">{esc(c.title)}</h3>
              <p style="margin:0 0 8px;font-size:13.5px;color:#334155;line-height:1.5;">{esc(c.summary)}</p>
              <div style="margin-bottom:8px;font-size:12px;color:#475569;font-family:monospace;">
                CVSS: <strong>{cvss}</strong> &nbsp;|&nbsp; EPSS: <strong>{epss}</strong> &nbsp;|&nbsp; Maturity: <strong>{esc(mat)}</strong> &nbsp;|&nbsp; Sources: <strong>{c.source_count}</strong>
              </div>
              {f'<div style="margin-bottom:8px;">{cves_html}</div>' if cves_html else ''}
              <ul style="margin:6px 0 0;padding-left:18px;">{links_html}</ul>
            </div>"""
        )

    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <title>{esc(analytics.title)}</title>
</head>
<body style="margin:0;padding:24px 12px;background:#f4f6f9;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;color:#0f172a;">
  <div style="max-width:740px;margin:0 auto;background:#ffffff;border:1px solid #dce3ec;border-radius:10px;overflow:hidden;">
    <div style="background:#111720;padding:22px 26px;color:#f8fafc;">
      <div style="font-family:monospace;font-size:11px;letter-spacing:0.1em;text-transform:uppercase;color:#2dd4bf;margin-bottom:6px;">ASTIC INTELLIGENCE DIGEST • LAST {window_hours}H</div>
      <h1 style="margin:0 0 6px;font-size:22px;line-height:1.25;">{esc(analytics.title)}</h1>
      <p style="margin:0;font-size:13.5px;color:#94a3b8;">{esc(analytics.subtitle)}</p>
    </div>

    <div style="padding:20px 26px;">
      <table role="presentation" style="width:100%;border-collapse:separate;border-spacing:8px 0;margin:0 -8px 18px;">
        <tr>
          <td style="width:25%;padding:12px;background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px;text-align:center;">
            <div style="font-size:11px;text-transform:uppercase;color:#64748b;">Clusters</div>
            <div style="font-size:22px;font-weight:700;font-family:monospace;color:#0f172a;">{analytics.current_clusters}</div>
            <div style="font-size:11px;font-family:monospace;color:#475569;">{_fmt_delta(analytics.cluster_delta)} vs prior</div>
          </td>
          <td style="width:25%;padding:12px;background:#fef2f2;border:1px solid #fecaca;border-radius:8px;text-align:center;">
            <div style="font-size:11px;text-transform:uppercase;color:#991b1b;">Critical</div>
            <div style="font-size:22px;font-weight:700;font-family:monospace;color:#b91c2c;">{analytics.current_critical}</div>
            <div style="font-size:11px;font-family:monospace;color:#991b1b;">{_fmt_delta(analytics.critical_delta)} vs prior</div>
          </td>
          <td style="width:25%;padding:12px;background:#fffbeb;border:1px solid #fde68a;border-radius:8px;text-align:center;">
            <div style="font-size:11px;text-transform:uppercase;color:#92400e;">CISA KEV</div>
            <div style="font-size:22px;font-weight:700;font-family:monospace;color:#b45309;">{analytics.current_kev}</div>
            <div style="font-size:11px;font-family:monospace;color:#92400e;">{_fmt_delta(analytics.kev_delta)} vs prior</div>
          </td>
          <td style="width:25%;padding:12px;background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px;text-align:center;">
            <div style="font-size:11px;text-transform:uppercase;color:#64748b;">Sources Indexed</div>
            <div style="font-size:22px;font-weight:700;font-family:monospace;color:#0f172a;">{analytics.current_articles}</div>
            <div style="font-size:11px;font-family:monospace;color:#475569;">{_fmt_delta(analytics.article_delta)} items</div>
          </td>
        </tr>
      </table>

      {f'<h2 style="margin:0 0 10px;font-size:14px;text-transform:uppercase;letter-spacing:0.06em;color:#475569;">Key Takeaways</h2><ul style="margin:0 0 20px;padding-left:18px;">{highlights_html}</ul>' if highlights_html else ''}

      {f'''<h2 style="margin:0 0 10px;font-size:14px;text-transform:uppercase;letter-spacing:0.06em;color:#475569;">Attack Vector Momentum</h2>
      <table style="width:100%;border-collapse:collapse;margin-bottom:22px;border:1px solid #e2e8f0;border-radius:6px;">
        <thead>
          <tr style="background:#f8fafc;">
            <th style="padding:7px 10px;text-align:left;font-size:11px;text-transform:uppercase;color:#64748b;border-bottom:1px solid #e2e8f0;">Attack Vector</th>
            <th style="padding:7px 10px;text-align:center;font-size:11px;text-transform:uppercase;color:#64748b;border-bottom:1px solid #e2e8f0;">Current</th>
            <th style="padding:7px 10px;text-align:center;font-size:11px;text-transform:uppercase;color:#64748b;border-bottom:1px solid #e2e8f0;">Prior</th>
            <th style="padding:7px 10px;text-align:center;font-size:11px;text-transform:uppercase;color:#64748b;border-bottom:1px solid #e2e8f0;">Trend</th>
          </tr>
        </thead>
        <tbody>{vector_rows}</tbody>
      </table>''' if vector_rows else ''}

      <h2 style="margin:0 0 12px;font-size:14px;text-transform:uppercase;letter-spacing:0.06em;color:#475569;">Prioritized Threat Clusters ({len(clusters)})</h2>
      {''.join(cluster_cards) if cluster_cards else '<p style="color:#64748b;font-size:13.5px;">No threat clusters matched this digest window.</p>'}
      {''.join([
          '<h2 style="margin:18px 0 8px;font-size:13px;text-transform:uppercase;letter-spacing:0.06em;color:#92400e;">Feed Health &amp; Staleness Watch</h2>',
          '<ul style="margin:0 0 8px;padding-left:18px;font-size:12.5px;color:#334155;">',
          *[
              f'<li style="margin:0 0 4px;"><strong>[Grade {esc(str(u["grade"]))}] {esc(str(u["name"]))}</strong> — {esc(str(u["freshness"]))} ({int(u.get("consecutive_failures") or 0)} consecutive failure(s))</li>'
              for u in analytics.unhealthy_sources
          ],
          *[
              f'<li style="margin:0 0 4px;"><strong>[Stale • Grade {esc(str(s["grade"]))}] {esc(str(s["name"]))}</strong> — No new items since {esc(str(s.get("last_new_item_at") or "unknown")[:10])}</li>'
              for s in analytics.stale_sources
          ],
          '</ul>',
      ]) if (analytics.unhealthy_sources or analytics.stale_sources) else ''}
    </div>

    <div style="padding:14px 26px;background:#f8fafc;border-top:1px solid #e2e8f0;font-size:11.5px;color:#64748b;">
      Generated by ASTIC at {esc(utc_now_iso())}
    </div>
  </div>
</body>
</html>
"""


def render_terminal_briefing(
    clusters: list[ClusterOut],
    *,
    window_hours: int,
    analytics: DigestAnalytics | None = None,
    use_color: bool = True,
) -> str:
    """Render an ANSI-styled executive intelligence digest for terminal/CLI use."""
    def c_text(code: str, text: str) -> str:
        return f"\033[{code}m{text}\033[0m" if use_color else text

    tier_colors = {
        "critical": "1;31",
        "high": "1;33",
        "medium": "36",
        "low": "32",
        "info": "90",
    }

    title = analytics.title.upper() if analytics else "ASTIC INTELLIGENCE BRIEFING"
    kev_count = analytics.current_kev if analytics else sum(1 for c in clusters if c.has_kev)
    crit_count = (
        analytics.current_critical
        if analytics
        else sum(1 for c in clusters if c.severity_tier == "critical")
    )
    high_count = (
        analytics.current_high if analytics else sum(1 for c in clusters if c.severity_tier == "high")
    )

    delta_line = ""
    if analytics:
        delta_line = (
            f"  Clusters: {analytics.current_clusters} ({_fmt_delta(analytics.cluster_delta)})"
            f"   Critical: {crit_count} ({_fmt_delta(analytics.critical_delta)})"
            f"   High: {high_count}"
            f"   CISA KEV: {kev_count} ({_fmt_delta(analytics.kev_delta)})"
        )
    else:
        delta_line = f"  Clusters: {len(clusters)}   Critical: {crit_count}   High: {high_count}   CISA KEV: {kev_count}"

    lines = [
        c_text("1;37", "=" * 88),
        c_text("1;36", f"  {title}")
        + c_text("90", f"  |  Window: {window_hours}h  |  UTC: {utc_now_iso()}"),
        c_text("37", delta_line),
        c_text("1;37", "=" * 88),
        "",
    ]

    if analytics and analytics.trending_vectors:
        lines.append(c_text("1;37", "  ATTACK VECTOR MOMENTUM (vs prior window):"))
        for v in analytics.trending_vectors[:5]:
            arrow = "▲" if v.delta > 0 else ("▼" if v.delta < 0 else "•")
            col = "1;31" if v.delta > 0 else ("32" if v.delta < 0 else "90")
            lines.append(
                f"    {c_text(col, arrow)} {v.name:<34s} {v.current_count:>2d} cluster(s) "
                + c_text(col, f"[{v.direction.upper()} {_fmt_delta(v.delta)}]")
            )
        lines.append("")

    if not clusters:
        lines.append("  No threat clusters matched the requested filter criteria.")
        return "\n".join(lines)

    for idx, c in enumerate(clusters, 1):
        tcol = tier_colors.get(c.severity_tier, "37")
        badge = c_text(tcol, f"[{c.severity_tier.upper():8s}]")
        score_str = c_text("1;37", f"{c.priority_score:5.1f}")
        kev_tag = c_text("1;41;37", " KEV ") + " " if c.has_kev else ""
        lines.append(f"{idx:2d}. {badge} {score_str}  {kev_tag}{c_text('1;37', c.title)}")

        cvss_str = f"CVSS {c.max_cvss:.1f}" if c.max_cvss is not None else "CVSS —"
        epss_str = f"EPSS {c.max_epss * 100:.1f}%" if c.max_epss is not None else "EPSS —"
        mat_str = EXPLOIT_MATURITY_LABELS.get(c.exploit_maturity, c.exploit_maturity)
        meta = (
            f"    Vector: {c.primary_attack_vector}  |  {cvss_str}  |  {epss_str}  |  "
            f"Maturity: {mat_str}  |  {c.source_count} source(s)"
        )
        lines.append(c_text("36", meta))

        tags: list[str] = []
        if c.cves:
            tags.append("CVEs: " + ", ".join(c.cves[:5]))
        if c.mitre_techniques:
            tags.append("ATT&CK: " + ", ".join(c.mitre_techniques[:5]))
        if c.threat_actors:
            tags.append("Actors: " + ", ".join(c.threat_actors[:3]))
        if tags:
            lines.append(c_text("90", "    " + "  •  ".join(tags)))

        summary = c.summary if len(c.summary) <= 220 else c.summary[:217].rsplit(" ", 1)[0] + "..."
        lines.append(f"    {summary}")
        for art in c.articles[:3]:
            lines.append(c_text("90", f"      - [{art.source_name}] {art.url}"))
        lines.append("")

    if analytics and (analytics.unhealthy_sources or analytics.stale_sources):
        lines.append(c_text("1;33", "  FEED HEALTH & STALENESS WATCH:"))
        for u in analytics.unhealthy_sources[:6]:
            lines.append(
                c_text("33", f"    ! [Grade {u['grade']}] {u['name']} ({u['freshness']}, {u.get('consecutive_failures', 0)} fail)")
            )
        for st in analytics.stale_sources[:6]:
            lines.append(
                c_text("90", f"    • [Stale {st['grade']}] {st['name']} (last new: {(st.get('last_new_item_at') or '—')[:10]})")
            )
        lines.append("")

    return "\n".join(lines)


def generate_briefing(db: Database, req: BriefingRequest) -> BriefingOut:
    from .feed_quality import get_digest_feed_health_watch

    cadence, window_hours = resolve_cadence_and_hours(req.cadence, req.hours)
    now = datetime.now(timezone.utc)
    since_dt = now - timedelta(hours=window_hours)
    prev_since_dt = since_dt - timedelta(hours=window_hours)

    since_iso = since_dt.replace(microsecond=0).isoformat().replace("+00:00", "Z")
    prev_since_iso = prev_since_dt.replace(microsecond=0).isoformat().replace("+00:00", "Z")

    current_all = db.list_clusters(
        kev_only=req.kev_only,
        min_priority=req.min_score if req.min_score > 0 else None,
        since_iso=since_iso,
        sort="priority",
        limit=max(req.limit * 2, 100),
    )
    previous_all = db.list_clusters(
        kev_only=req.kev_only,
        min_priority=req.min_score if req.min_score > 0 else None,
        since_iso=prev_since_iso,
        until_iso=since_iso,
        sort="priority",
        limit=max(req.limit * 2, 100),
    )

    if req.categories:
        allowed = set(req.categories)
        current_all = [c for c in current_all if allowed.intersection(c.categories)]
        previous_all = [c for c in previous_all if allowed.intersection(c.categories)]

    analytics = compute_digest_analytics(
        current_all,
        previous_all,
        cadence=cadence,
        window_hours=window_hours,
    )
    unhealthy, stale = get_digest_feed_health_watch(db)
    analytics.unhealthy_sources = unhealthy
    analytics.stale_sources = stale
    clusters = current_all[: req.limit]

    md_content = render_markdown_briefing(clusters, window_hours=window_hours, analytics=analytics)
    html_content = render_html_email_briefing(clusters, window_hours=window_hours, analytics=analytics)

    if req.format == "json":
        content = json.dumps(
            {
                "analytics": analytics.model_dump(),
                "clusters": [c.model_dump() for c in clusters],
            },
            indent=2,
        )
    elif req.format == "html":
        content = html_content
    else:
        content = md_content

    return BriefingOut(
        generated_at=utc_now_iso(),
        cadence=cadence,
        title=analytics.title,
        window_hours=window_hours,
        cluster_count=len(clusters),
        kev_count=analytics.current_kev,
        critical_count=analytics.current_critical,
        format=req.format,
        content=content,
        html_content=html_content,
        analytics=analytics,
        clusters=clusters,
    )


def send_webhook_briefing(webhook_url: str, briefing: BriefingOut) -> tuple[bool, str]:
    """Post a compact digest to Slack or Discord incoming webhooks."""
    top_lines = []
    for c in briefing.clusters[:8]:
        cvss = f"CVSS {c.max_cvss:.1f}" if c.max_cvss is not None else "No CVSS"
        epss = f"EPSS {c.max_epss * 100:.1f}%" if c.max_epss is not None else "No EPSS"
        kev = " [CISA KEV]" if c.has_kev else ""
        top_lines.append(
            f"• [{c.severity_tier.upper()} {c.priority_score:.0f}]{kev} *{c.title}*\n"
            f"  _{c.primary_attack_vector}_ | {cvss} | {epss} | {c.source_count} source(s)"
        )
    trend_note = ""
    if briefing.analytics and briefing.analytics.trending_vectors:
        top_v = briefing.analytics.trending_vectors[0]
        trend_note = f"\nTop Attack Vector: *{top_v.name}* ({top_v.current_count}, {top_v.direction.upper()} {_fmt_delta(top_v.delta)})"

    body_text = (
        f"*{briefing.title}* ({briefing.cluster_count} clusters, "
        f"{briefing.critical_count} Critical, {briefing.kev_count} KEV — last {briefing.window_hours}h)"
        f"{trend_note}\n\n"
        + ("\n".join(top_lines) if top_lines else "_No matching threats in this window._")
    )

    is_discord = "discord.com/api/webhooks" in webhook_url.lower()
    payload = {"content": body_text[:1950]} if is_discord else {"text": body_text[:3500]}

    pool = urllib3.PoolManager(timeout=urllib3.Timeout(connect=5.0, read=settings.http_timeout))
    try:
        resp = pool.request(
            "POST",
            webhook_url,
            body=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json", "User-Agent": settings.user_agent},
        )
        if 200 <= resp.status < 300:
            return True, f"Delivered webhook notification (HTTP {resp.status})."
        return False, f"Webhook returned HTTP {resp.status}: {resp.data.decode('utf-8', errors='replace')[:200]}"
    except Exception as exc:
        return False, f"Webhook delivery failed: {exc}"


def send_email_briefing(to_addresses: list[str], briefing: BriefingOut) -> tuple[bool, str]:
    """Send a multipart plain-text (Markdown) + HTML email digest via configured SMTP server."""
    if not settings.smtp_host:
        return (
            False,
            "SMTP is not configured. Set ASTIC_SMTP_HOST (and optionally ASTIC_SMTP_PORT, "
            "ASTIC_SMTP_USER, ASTIC_SMTP_PASSWORD, ASTIC_SMTP_FROM).",
        )
    if not to_addresses:
        return False, "No recipient email addresses provided."

    msg = EmailMessage()
    msg["Subject"] = (
        f"[ASTIC] {briefing.title} — "
        f"{briefing.critical_count} Critical, {briefing.kev_count} KEV"
    )
    msg["From"] = settings.smtp_from
    msg["To"] = ", ".join(to_addresses)

    plain_text = (
        briefing.content
        if briefing.format == "markdown"
        else render_markdown_briefing(
            briefing.clusters,
            window_hours=briefing.window_hours,
            analytics=briefing.analytics,
        )
    )
    msg.set_content(plain_text)
    if briefing.html_content:
        msg.add_alternative(briefing.html_content, subtype="html")

    try:
        with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=15) as server:
            if settings.smtp_use_tls:
                server.starttls()
            if settings.smtp_user and settings.smtp_password:
                server.login(settings.smtp_user, settings.smtp_password)
            server.send_message(msg)
        return True, f"Sent '{briefing.title}' email to {', '.join(to_addresses)}."
    except Exception as exc:
        return False, f"SMTP delivery failed: {exc}"

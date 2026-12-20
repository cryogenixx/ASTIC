from __future__ import annotations

import json
import smtplib
from email.message import EmailMessage

import urllib3

from .config import settings
from .database import Database
from .models import (
    AlertEvalResult,
    AlertEventOut,
    AlertRuleCreate,
    AlertRuleOut,
    ClusterOut,
    EXPLOIT_MATURITY_LABELS,
)


STARTER_WATCHLIST_RULES: list[AlertRuleCreate] = [
    AlertRuleCreate(
        name="Edge & VPN CISA KEV Watchlist",
        description="High-urgency alert when an Edge/VPN appliance vulnerability enters CISA KEV with CVSS >= 8.0.",
        vendors=["Fortinet", "Cisco", "Ivanti", "Palo Alto Networks", "Citrix"],
        attack_vectors=["Edge / VPN Appliance Exploit"],
        min_cvss=8.0,
        kev_only=True,
    ),
    AlertRuleCreate(
        name="Supply Chain & CI/CD Watchlist",
        description="Tracks malicious npm/PyPI packages, GitHub Actions runner compromises, and OSS supply chain alerts.",
        keywords=["npm", "pypi", "github actions", "supply chain", "typosquat"],
        attack_vectors=["Supply Chain Compromise"],
        min_priority=30.0,
    ),
    AlertRuleCreate(
        name="Imminent Exploitation (EPSS >= 50%)",
        description="Alerts on any vulnerability cluster with EPSS exploitation probability >= 50% or active exploitation.",
        exploit_maturities=["weaponized_kev", "active_exploitation"],
        min_epss=0.50,
    ),
]


def seed_starter_alert_rules(db: Database) -> int:
    """Seed helpful starter watchlist rules if they do not already exist."""
    existing_names = {r.name.lower() for r in db.list_alert_rules()}
    added = 0
    for rule in STARTER_WATCHLIST_RULES:
        if rule.name.lower() in existing_names:
            continue
        db.create_alert_rule(rule)
        added += 1
    return added


def match_rule_against_cluster(rule: AlertRuleOut, cluster: ClusterOut) -> tuple[bool, list[str]]:
    """
    Evaluate a single watchlist rule against a cluster.
    All configured criteria are ANDed together; values within each list criterion are ORed.
    """
    reasons: list[str] = []

    # 1. KEV filter
    if rule.kev_only:
        if not cluster.has_kev:
            return False, []
        reasons.append("CISA KEV")

    # 2. Priority score threshold
    if rule.min_priority is not None:
        if cluster.priority_score < rule.min_priority:
            return False, []
        reasons.append(f"Priority {cluster.priority_score:.0f} >= {rule.min_priority:.0f}")

    # 3. CVSS threshold
    if rule.min_cvss is not None:
        if cluster.max_cvss is None or cluster.max_cvss < rule.min_cvss:
            return False, []
        reasons.append(f"CVSS {cluster.max_cvss:.1f} >= {rule.min_cvss:.1f}")

    # 4. EPSS threshold
    if rule.min_epss is not None:
        if cluster.max_epss is None or cluster.max_epss < rule.min_epss:
            return False, []
        reasons.append(f"EPSS {cluster.max_epss * 100:.1f}% >= {rule.min_epss * 100:.0f}%")

    # 5. Exploit maturity
    if rule.exploit_maturities:
        if cluster.exploit_maturity not in rule.exploit_maturities:
            return False, []
        reasons.append(
            f"Maturity: {EXPLOIT_MATURITY_LABELS.get(cluster.exploit_maturity, cluster.exploit_maturity)}"
        )

    # 6. Categories
    if rule.categories:
        matched_cats = sorted(set(rule.categories).intersection(cluster.categories))
        if not matched_cats:
            return False, []
        reasons.append(f"Category: {', '.join(matched_cats)}")

    # 7. Attack vectors
    if rule.attack_vectors:
        wanted = {v.lower() for v in rule.attack_vectors}
        cluster_vecs = [cluster.primary_attack_vector, *cluster.attack_vectors]
        matched_vecs = sorted({v for v in cluster_vecs if v.lower() in wanted})
        if not matched_vecs:
            return False, []
        reasons.append(f"Vector: {', '.join(matched_vecs)}")

    # 8. Vendors
    if rule.vendors:
        wanted_v = {v.lower() for v in rule.vendors}
        matched_v = sorted(
            {v for v in cluster.vendors if v.lower() in wanted_v or any(w in v.lower() for w in wanted_v)}
        )
        if not matched_v:
            return False, []
        reasons.append(f"Vendor: {', '.join(matched_v)}")

    # 9. Threat actors
    if rule.threat_actors:
        wanted_a = {a.lower() for a in rule.threat_actors}
        matched_a = sorted(
            {a for a in cluster.threat_actors if a.lower() in wanted_a or any(w in a.lower() for w in wanted_a)}
        )
        if not matched_a:
            return False, []
        reasons.append(f"Actor: {', '.join(matched_a)}")

    # 10. Keywords (matches title, summary, CVEs, MITRE, vendors, actors, or article titles)
    if rule.keywords:
        haystack = " ".join(
            [
                cluster.title,
                cluster.summary,
                " ".join(cluster.cves),
                " ".join(cluster.mitre_techniques),
                " ".join(cluster.vendors),
                " ".join(cluster.threat_actors),
                " ".join(a.title for a in cluster.articles),
            ]
        ).lower()
        matched_kw = [kw for kw in rule.keywords if kw.strip().lower() in haystack]
        if not matched_kw:
            return False, []
        reasons.append(f"Keyword: {', '.join(matched_kw[:3])}")

    # Guard against completely empty catch-all rules matching nothing explicitly
    if not reasons:
        reasons.append("Matched all clusters")

    return True, reasons


def _deliver_alert_notification(rule: AlertRuleOut, event: AlertEventOut) -> bool:
    delivered = False
    cvss_str = f"CVSS {event.max_cvss:.1f}" if event.max_cvss is not None else "CVSS —"
    epss_str = f"EPSS {event.max_epss * 100:.1f}%" if event.max_epss is not None else "EPSS —"
    kev_str = " [CISA KEV]" if event.has_kev else ""

    if rule.webhook_url:
        text = (
            f"*[ASTIC Alert — {rule.name}]*{kev_str}\n"
            f"[{event.severity_tier.upper()} {event.priority_score:.0f}/100] *{event.cluster_title}*\n"
            f"Vector: _{event.primary_attack_vector}_ | {cvss_str} | {epss_str}\n"
            f"Matched: {' • '.join(event.matched_reasons)}"
        )
        is_discord = "discord.com/api/webhooks" in rule.webhook_url.lower()
        payload = {"content": text[:1950]} if is_discord else {"text": text[:3500]}
        try:
            pool = urllib3.PoolManager(timeout=urllib3.Timeout(connect=5.0, read=10.0))
            resp = pool.request(
                "POST",
                rule.webhook_url,
                body=json.dumps(payload).encode("utf-8"),
                headers={"Content-Type": "application/json", "User-Agent": settings.user_agent},
            )
            if 200 <= resp.status < 300:
                delivered = True
        except Exception:
            pass

    if rule.email_to and settings.smtp_host:
        msg = EmailMessage()
        msg["Subject"] = f"[ASTIC Alert: {rule.name}] {event.cluster_title}"
        msg["From"] = settings.smtp_from
        msg["To"] = ", ".join(rule.email_to)
        msg.set_content(
            f"Watchlist Rule: {rule.name}\n"
            f"Cluster: {event.cluster_title}\n"
            f"Priority: {event.priority_score:.0f}/100 ({event.severity_tier.upper()})\n"
            f"Attack Vector: {event.primary_attack_vector}\n"
            f"Scores: {cvss_str} | {epss_str}{' | CISA KEV' if event.has_kev else ''}\n"
            f"CVEs: {', '.join(event.cves) or 'None'}\n"
            f"Match Reasons: {', '.join(event.matched_reasons)}\n"
        )
        try:
            with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=12) as server:
                if settings.smtp_use_tls:
                    server.starttls()
                if settings.smtp_user and settings.smtp_password:
                    server.login(settings.smtp_user, settings.smtp_password)
                server.send_message(msg)
            delivered = True
        except Exception:
            pass

    return delivered


def evaluate_alert_rules(db: Database, *, notify: bool = False) -> AlertEvalResult:
    """Evaluate all enabled watchlist alert rules against current clusters and record new events."""
    rules = db.list_alert_rules(enabled_only=True)
    if not rules:
        return AlertEvalResult(rules_evaluated=0, new_alerts=0, notifications_sent=0, events=[])

    clusters = db.list_clusters(sort="priority", limit=250)
    new_events: list[AlertEventOut] = []
    notifications_sent = 0

    for rule in rules:
        for cluster in clusters:
            matched, reasons = match_rule_against_cluster(rule, cluster)
            if not matched:
                continue
            event, is_new = db.record_alert_event(
                rule_id=rule.id,
                cluster=cluster,
                matched_reasons=reasons,
                notified=False,
            )
            if is_new and event is not None:
                if notify and (rule.webhook_url or rule.email_to):
                    if _deliver_alert_notification(rule, event):
                        db.mark_alert_notified(event.id)
                        event.notified = True
                        notifications_sent += 1
                new_events.append(event)

    return AlertEvalResult(
        rules_evaluated=len(rules),
        new_alerts=len(new_events),
        notifications_sent=notifications_sent,
        events=new_events,
    )

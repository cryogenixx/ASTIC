from __future__ import annotations

import json
import sqlite3
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import get_args

import click
import uvicorn

from .alerts import evaluate_alert_rules, seed_starter_alert_rules
from .api import create_app
from .auth import get_okta_config_out, hash_password
from .briefing import (
    generate_briefing,
    render_terminal_briefing,
    send_email_briefing,
    send_webhook_briefing,
)
from .clustering import rebuild_clusters
from .config import settings
from .database import Database
from .demo_data import seed_demo_data
from .hunt_cql import generate_cql_hunt_for_cluster
from .ingestion import ingest_sources, test_feed
from .misp_export import export_clusters_to_misp, push_clusters_to_misp
from .models import (
    AlertRuleCreate,
    BriefingRequest,
    CATEGORY_LABELS,
    FeedType,
    IOCCreate,
    SourceCreate,
    SourceUpdate,
)
from .scheduler import compute_due_sources, poll_due_sources
from .static_site import export_static_site
from .stix_taxii import export_clusters_to_stix2, export_iocs_to_stix2

FEED_TYPE_CHOICES = list(get_args(FeedType))


CADENCE_ALIASES = {
    "daily": "daily",
    "24h": "daily",
    "3d": "trend_3d",
    "trend_3d": "trend_3d",
    "72h": "trend_3d",
    "weekly": "weekly",
    "7d": "weekly",
}


def _get_db(ctx: click.Context) -> Database:
    db_path = ctx.obj.get("db_path") if ctx.obj else None
    return Database(db_path=db_path or settings.db_path)


def _run_brief_output(
    db: Database,
    *,
    cadence: str | None,
    hours: int,
    fmt: str,
    min_score: float,
    limit: int,
    kev_only: bool,
    categories: tuple[str, ...],
    no_color: bool,
    output: Path | None,
) -> None:
    norm_cadence = CADENCE_ALIASES.get(cadence.lower()) if cadence else None
    req = BriefingRequest(
        cadence=norm_cadence,  # type: ignore[arg-type]
        hours=hours,
        min_score=min_score,
        limit=limit,
        kev_only=kev_only,
        categories=list(categories),
        format="markdown" if fmt == "terminal" else fmt,  # type: ignore[arg-type]
    )
    briefing = generate_briefing(db, req)
    if fmt == "terminal":
        rendered = render_terminal_briefing(
            briefing.clusters,
            window_hours=briefing.window_hours,
            analytics=briefing.analytics,
            use_color=(not no_color and output is None and sys.stdout.isatty()),
        )
    else:
        rendered = briefing.content

    if output:
        output.write_text(rendered, encoding="utf-8")
        click.echo(f"Wrote {briefing.title} ({fmt}, {briefing.cluster_count} clusters) to {output}")
    else:
        click.echo(rendered)


@click.group()
@click.option("--db", "db_path", type=click.Path(path_type=Path), default=None, help="Path to SQLite database.")
@click.pass_context
def cli(ctx: click.Context, db_path: Path | None) -> None:
    """ASTIC — Cybersecurity RSS & Threat Intelligence Aggregator CLI."""
    ctx.ensure_object(dict)
    ctx.obj["db_path"] = db_path


@cli.command("ingest")
@click.option("--source-id", "source_ids", type=int, multiple=True, help="Restrict ingestion to specific source ID(s).")
@click.option("--no-enrich", is_flag=True, help="Skip live CISA KEV / EPSS / CVE.org enrichment.")
@click.pass_context
def cmd_ingest(ctx: click.Context, source_ids: tuple[int, ...], no_enrich: bool) -> None:
    """Fetch enabled RSS/JSON feeds, enrich CVEs, and rebuild story clusters."""
    db = _get_db(ctx)
    ids = list(source_ids) if source_ids else None
    click.echo("Ingesting configured cybersecurity sources...")
    result = ingest_sources(db, source_ids=ids, enrich=not no_enrich, recluster=True)
    click.echo(
        f"Done in {result.duration_seconds}s: "
        f"{result.sources_succeeded}/{result.sources_processed} sources succeeded, "
        f"{result.new_articles} new articles, {result.cves_enriched} CVEs enriched, "
        f"{result.clusters_built} clusters built."
    )
    if result.sources_failed:
        click.echo("\nFailed sources:", err=True)
        for d in result.details:
            if d.status == "error":
                click.echo(f"  - [{d.source_id}] {d.source_name}: {d.error}", err=True)


@cli.command("recluster")
@click.option("--days", default=14, show_default=True, help="Clustering lookback window in days.")
@click.pass_context
def cmd_recluster(ctx: click.Context, days: int) -> None:
    """Re-run hybrid story clustering and scoring on stored articles."""
    db = _get_db(ctx)
    count = rebuild_clusters(db, window_days=days)
    click.echo(f"Rebuilt {count} correlated threat clusters.")


@cli.command("seed-demo")
@click.pass_context
def cmd_seed_demo(ctx: click.Context) -> None:
    """Load realistic sample CTI stories, CVEs (CVSS/EPSS/KEV), and clusters for offline testing."""
    db = _get_db(ctx)
    res = seed_demo_data(db)
    click.echo(
        f"Seeded {res['articles_seeded']} sample articles, {res['cves_seeded']} enriched CVEs, "
        f"and {res['clusters_built']} correlated clusters."
    )


@cli.command("digest")
@click.argument("cadence", type=click.Choice(["daily", "3d", "trend_3d", "weekly"], case_sensitive=False))
@click.option(
    "--format",
    "fmt",
    type=click.Choice(["terminal", "markdown", "html", "json"], case_sensitive=False),
    default="terminal",
    show_default=True,
)
@click.option("--min-score", default=0.0, show_default=True, help="Minimum priority score (0-100).")
@click.option("--limit", default=20, show_default=True, help="Maximum number of clusters to include.")
@click.option("--kev-only", is_flag=True, help="Only include CISA KEV clusters.")
@click.option(
    "--category",
    "categories",
    multiple=True,
    type=click.Choice(list(CATEGORY_LABELS.keys())),
    help="Filter by one or more source categories.",
)
@click.option("--no-color", is_flag=True, help="Disable ANSI colors in terminal output.")
@click.option("--output", "-o", type=click.Path(path_type=Path), default=None, help="Write digest to file (.md, .html, .json).")
@click.pass_context
def cmd_digest(
    ctx: click.Context,
    cadence: str,
    fmt: str,
    min_score: float,
    limit: int,
    kev_only: bool,
    categories: tuple[str, ...],
    no_color: bool,
    output: Path | None,
) -> None:
    """Generate a Daily (24h), 3-Day Trend (72h), or Weekly (7d) threat digest with trend deltas."""
    db = _get_db(ctx)
    _run_brief_output(
        db,
        cadence=cadence,
        hours=72,
        fmt=fmt.lower(),
        min_score=min_score,
        limit=limit,
        kev_only=kev_only,
        categories=categories,
        no_color=no_color,
        output=output,
    )


@cli.command("brief")
@click.option(
    "--cadence",
    type=click.Choice(["daily", "3d", "trend_3d", "weekly"], case_sensitive=False),
    default=None,
    help="Use a built-in digest preset: daily (24h), 3d/trend_3d (72h), or weekly (7d).",
)
@click.option(
    "--format",
    "fmt",
    type=click.Choice(["terminal", "markdown", "html", "json"], case_sensitive=False),
    default="terminal",
    show_default=True,
)
@click.option("--hours", default=72, show_default=True, help="Lookback window in hours (ignored if --cadence is set).")
@click.option("--min-score", default=0.0, show_default=True, help="Minimum priority score (0-100).")
@click.option("--limit", default=15, show_default=True, help="Maximum number of clusters to include.")
@click.option("--kev-only", is_flag=True, help="Only include CISA KEV clusters.")
@click.option(
    "--category",
    "categories",
    multiple=True,
    type=click.Choice(list(CATEGORY_LABELS.keys())),
    help="Filter by one or more source categories.",
)
@click.option("--no-color", is_flag=True, help="Disable ANSI colors in terminal output.")
@click.option("--output", "-o", type=click.Path(path_type=Path), default=None, help="Write briefing to file.")
@click.pass_context
def cmd_brief(
    ctx: click.Context,
    cadence: str | None,
    fmt: str,
    hours: int,
    min_score: float,
    limit: int,
    kev_only: bool,
    categories: tuple[str, ...],
    no_color: bool,
    output: Path | None,
) -> None:
    """Generate a terminal, Markdown, HTML email, or JSON threat intelligence briefing."""
    db = _get_db(ctx)
    _run_brief_output(
        db,
        cadence=cadence,
        hours=hours,
        fmt=fmt.lower(),
        min_score=min_score,
        limit=limit,
        kev_only=kev_only,
        categories=categories,
        no_color=no_color,
        output=output,
    )


@cli.command("notify")
@click.option("--webhook", required=True, help="Slack or Discord incoming webhook URL.")
@click.option(
    "--cadence",
    type=click.Choice(["daily", "3d", "trend_3d", "weekly"], case_sensitive=False),
    default="daily",
    show_default=True,
)
@click.option("--min-score", default=40.0, show_default=True, help="Minimum priority score.")
@click.option("--kev-only", is_flag=True, help="Only send CISA KEV clusters.")
@click.pass_context
def cmd_notify(ctx: click.Context, webhook: str, cadence: str, min_score: float, kev_only: bool) -> None:
    """Send a Daily, 3-Day Trend, or Weekly threat digest to Slack or Discord."""
    db = _get_db(ctx)
    norm = CADENCE_ALIASES[cadence.lower()]
    req = BriefingRequest(cadence=norm, min_score=min_score, kev_only=kev_only, limit=12, format="markdown")  # type: ignore[arg-type]
    briefing = generate_briefing(db, req)
    ok, msg = send_webhook_briefing(webhook, briefing)
    if not ok:
        click.echo(msg, err=True)
        raise SystemExit(1)
    click.echo(msg)


@cli.command("email")
@click.option("--to", "recipients", required=True, multiple=True, help="Recipient email address (repeatable).")
@click.option(
    "--cadence",
    type=click.Choice(["daily", "3d", "trend_3d", "weekly"], case_sensitive=False),
    default="daily",
    show_default=True,
)
@click.option("--min-score", default=0.0, show_default=True, help="Minimum priority score.")
@click.option("--kev-only", is_flag=True, help="Only include CISA KEV clusters.")
@click.pass_context
def cmd_email(
    ctx: click.Context,
    recipients: tuple[str, ...],
    cadence: str,
    min_score: float,
    kev_only: bool,
) -> None:
    """Send a multipart HTML + Markdown email digest via configured ASTIC_SMTP_* server."""
    db = _get_db(ctx)
    norm = CADENCE_ALIASES[cadence.lower()]
    req = BriefingRequest(cadence=norm, min_score=min_score, kev_only=kev_only, limit=20, format="markdown")  # type: ignore[arg-type]
    briefing = generate_briefing(db, req)
    ok, msg = send_email_briefing(list(recipients), briefing)
    if not ok:
        click.echo(msg, err=True)
        raise SystemExit(1)
    click.echo(msg)


# ---- Sources CRUD Subcommands ----


@cli.group("sources")
def cmd_sources() -> None:
    """Add, list, update, test, and remove cybersecurity RSS/JSON sources."""


@cmd_sources.command("list")
@click.option("--category", default=None, type=click.Choice(list(CATEGORY_LABELS.keys())))
@click.option("--json-out", is_flag=True, help="Output raw JSON.")
@click.pass_context
def sources_list(ctx: click.Context, category: str | None, json_out: bool) -> None:
    db = _get_db(ctx)
    sources = db.list_sources(category=category)
    if json_out:
        click.echo(json.dumps([s.model_dump() for s in sources], indent=2))
        return
    click.echo(f"{'ID':>3}  {'ST':2}  {'CATEGORY':18}  {'WEIGHT':6}  {'ITEMS':5}  {'NAME'}")
    click.echo("-" * 82)
    for s in sources:
        st = "ON" if s.enabled else "--"
        click.echo(
            f"{s.id:>3}  {st:2}  {s.category:18}  {s.trust_weight:6.2f}  {s.article_count:5d}  {s.name}"
        )


@cmd_sources.command("add")
@click.option("--name", required=True, help="Display name for the source.")
@click.option("--url", required=True, help="RSS, Atom, RDF, or CISA KEV JSON feed URL.")
@click.option(
    "--category",
    default="news",
    show_default=True,
    type=click.Choice(list(CATEGORY_LABELS.keys())),
)
@click.option("--feed-type", default="rss", show_default=True, type=click.Choice(FEED_TYPE_CHOICES))
@click.option("--trust-weight", default=1.0, show_default=True, type=float)
@click.option("--interval", default=60, show_default=True, type=int, help="Polling interval in minutes.")
@click.option("--tags", default="", help="Comma-separated tags.")
@click.pass_context
def sources_add(
    ctx: click.Context,
    name: str,
    url: str,
    category: str,
    feed_type: str,
    trust_weight: float,
    interval: int,
    tags: str,
) -> None:
    db = _get_db(ctx)
    tag_list = [t.strip() for t in tags.split(",") if t.strip()]
    try:
        created = db.create_source(
            SourceCreate(
                name=name,
                url=url,
                category=category,  # type: ignore[arg-type]
                feed_type=feed_type,  # type: ignore[arg-type]
                trust_weight=trust_weight,
                poll_interval_minutes=interval,
                tags=tag_list,
            )
        )
    except sqlite3.IntegrityError:
        click.echo("Error: a source with that URL already exists.", err=True)
        raise SystemExit(1)
    click.echo(f"Added source [{created.id}] {created.name} ({created.category})")


@cmd_sources.command("update")
@click.argument("source_id", type=int)
@click.option("--name", default=None)
@click.option("--url", default=None)
@click.option("--category", default=None, type=click.Choice(list(CATEGORY_LABELS.keys())))
@click.option("--enable/--disable", "enabled", default=None)
@click.option("--trust-weight", default=None, type=float)
@click.option("--interval", default=None, type=int)
@click.pass_context
def sources_update(
    ctx: click.Context,
    source_id: int,
    name: str | None,
    url: str | None,
    category: str | None,
    enabled: bool | None,
    trust_weight: float | None,
    interval: int | None,
) -> None:
    db = _get_db(ctx)
    payload_data = {}
    if name is not None:
        payload_data["name"] = name
    if url is not None:
        payload_data["url"] = url
    if category is not None:
        payload_data["category"] = category
    if enabled is not None:
        payload_data["enabled"] = enabled
    if trust_weight is not None:
        payload_data["trust_weight"] = trust_weight
    if interval is not None:
        payload_data["poll_interval_minutes"] = interval

    updated = db.update_source(source_id, SourceUpdate(**payload_data))
    if not updated:
        click.echo(f"Error: source {source_id} not found.", err=True)
        raise SystemExit(1)
    click.echo(
        f"Updated source [{updated.id}] {updated.name} "
        f"(enabled={updated.enabled}, category={updated.category}, weight={updated.trust_weight})"
    )


@cmd_sources.command("remove")
@click.argument("source_id", type=int)
@click.pass_context
def sources_remove(ctx: click.Context, source_id: int) -> None:
    db = _get_db(ctx)
    if not db.delete_source(source_id):
        click.echo(f"Error: source {source_id} not found.", err=True)
        raise SystemExit(1)
    rebuild_clusters(db)
    click.echo(f"Removed source [{source_id}] and refreshed clusters.")


@cmd_sources.command("test")
@click.argument("url")
@click.option("--feed-type", default="rss", type=click.Choice(FEED_TYPE_CHOICES))
def sources_test(url: str, feed_type: str) -> None:
    res = test_feed(url, feed_type=feed_type)
    if not res.ok:
        click.echo(f"Feed test failed: {res.error}", err=True)
        raise SystemExit(1)
    click.echo(f"OK — {res.title or 'Untitled Feed'} ({res.entry_count} entries sampled)")
    for t in res.sample_titles:
        click.echo(f"  • {t}")


@cli.command("poll-once")
@click.option("--force", is_flag=True, help="Poll all enabled sources even if poll_interval_minutes has not elapsed.")
@click.option("--no-enrich", is_flag=True, help="Skip live CVE enrichment.")
@click.option("--no-notify", is_flag=True, help="Evaluate watchlist rules without dispatching webhooks/emails.")
@click.pass_context
def cmd_poll_once(ctx: click.Context, force: bool, no_enrich: bool, no_notify: bool) -> None:
    """Poll due sources based on each feed's poll_interval_minutes and evaluate watchlist alert rules."""
    db = _get_db(ctx)
    due = compute_due_sources(db)
    due_count = sum(1 for d in due if d.due_now)
    if not force and due_count == 0:
        eval_res = evaluate_alert_rules(db, notify=not no_notify)
        click.echo(
            f"No feeds currently due ({len(due)} enabled). "
            f"Evaluated {eval_res.rules_evaluated} rule(s): {eval_res.new_alerts} new alert(s)."
        )
        return
    ingest_res, new_alerts = poll_due_sources(
        db,
        force=force,
        enrich=not no_enrich,
        notify_alerts=not no_notify,
    )
    if ingest_res:
        click.echo(
            f"Polled {ingest_res.sources_succeeded}/{ingest_res.sources_processed} source(s) in "
            f"{ingest_res.duration_seconds}s: {ingest_res.new_articles} new articles, "
            f"{ingest_res.clusters_built} clusters, {new_alerts} new watchlist alert(s)."
        )


@cli.command("export-misp")
@click.option("--cluster-id", type=int, default=None, help="Export a single cluster as one MISP Event.")
@click.option("--hours", default=168, show_default=True, help="Lookback window in hours for bulk export.")
@click.option("--min-score", default=0.0, show_default=True, help="Minimum priority score.")
@click.option("--kev-only", is_flag=True, help="Only export CISA KEV clusters.")
@click.option(
    "--tlp",
    default="tlp:clear",
    show_default=True,
    type=click.Choice(["tlp:clear", "tlp:green", "tlp:amber", "tlp:red"]),
)
@click.option("--output", "-o", type=click.Path(path_type=Path), default=None, help="Write MISP JSON to file.")
@click.option("--push", is_flag=True, help="Push exported events directly to ASTIC_MISP_URL.")
@click.pass_context
def cmd_export_misp(
    ctx: click.Context,
    cluster_id: int | None,
    hours: int,
    min_score: float,
    kev_only: bool,
    tlp: str,
    output: Path | None,
    push: bool,
) -> None:
    """Export clusters to MISP 2.4+ Core Format JSON (with vulnerability objects & galaxy tags) or push directly."""
    db = _get_db(ctx)
    if cluster_id is not None:
        cluster = db.get_cluster(cluster_id)
        if not cluster:
            click.echo(f"Error: cluster {cluster_id} not found.", err=True)
            raise SystemExit(1)
        clusters = [cluster]
        single = True
    else:
        since_iso = (
            (datetime.now(timezone.utc) - timedelta(hours=hours))
            .replace(microsecond=0)
            .isoformat()
            .replace("+00:00", "Z")
        )
        clusters = db.list_clusters(
            kev_only=kev_only,
            min_priority=min_score if min_score > 0 else None,
            since_iso=since_iso,
            sort="priority",
            limit=100,
        )
        single = False

    if push:
        res = push_clusters_to_misp(clusters, tlp=tlp)
        click.echo(res.message)
        for err in res.errors:
            click.echo(f"  - {err}", err=True)
        if not res.ok:
            raise SystemExit(1)
        return

    payload = export_clusters_to_misp(clusters, tlp=tlp, single_event=single)
    rendered = json.dumps(payload, indent=2)
    if output:
        output.write_text(rendered, encoding="utf-8")
        click.echo(f"Wrote {len(clusters)} MISP event(s) to {output}")
    else:
        click.echo(rendered)


@cli.command("export-stix")
@click.option("--cluster-id", type=int, default=None, help="Export a single cluster as a STIX 2.1 bundle.")
@click.option("--hours", default=168, show_default=True, help="Lookback window in hours for bulk export.")
@click.option("--min-score", default=0.0, show_default=True, help="Minimum priority score.")
@click.option("--kev-only", is_flag=True, help="Only export CISA KEV clusters.")
@click.option("--iocs-only", is_flag=True, help="Export only active IOCs as STIX 2.1 Indicator objects.")
@click.option("--include-iocs/--no-include-iocs", default=True, show_default=True, help="Include linked active IOCs.")
@click.option(
    "--tlp",
    default="tlp:clear",
    show_default=True,
    type=click.Choice(["tlp:clear", "tlp:green", "tlp:amber", "tlp:red"]),
)
@click.option("--output", "-o", type=click.Path(path_type=Path), default=None, help="Write STIX 2.1 JSON to file.")
@click.pass_context
def cmd_export_stix(
    ctx: click.Context,
    cluster_id: int | None,
    hours: int,
    min_score: float,
    kev_only: bool,
    iocs_only: bool,
    include_iocs: bool,
    tlp: str,
    output: Path | None,
) -> None:
    """Export ASTIC intelligence, clusters, Malpedia/ETDA entities, and IOCs as a STIX 2.1 Bundle."""
    db = _get_db(ctx)
    if iocs_only:
        iocs = db.list_iocs(include_expired=False, limit=300)
        payload = export_iocs_to_stix2(iocs, tlp=tlp)
        label = f"{len(iocs)} active IOC(s)"
    elif cluster_id is not None:
        cluster = db.get_cluster(cluster_id)
        if not cluster:
            click.echo(f"Error: cluster {cluster_id} not found.", err=True)
            raise SystemExit(1)
        iocs_map = {cluster.id: db.list_active_iocs_for_cluster(cluster)} if include_iocs else None
        payload = export_clusters_to_stix2([cluster], iocs_by_cluster=iocs_map, tlp=tlp)
        label = f"cluster #{cluster_id} ({len(payload.get('objects', []))} STIX objects)"
    else:
        since_iso = (
            (datetime.now(timezone.utc) - timedelta(hours=hours))
            .replace(microsecond=0)
            .isoformat()
            .replace("+00:00", "Z")
        )
        clusters = db.list_clusters(
            kev_only=kev_only,
            min_priority=min_score if min_score > 0 else None,
            since_iso=since_iso,
            sort="priority",
            limit=100,
        )
        iocs_map = (
            {c.id: db.list_active_iocs_for_cluster(c) for c in clusters}
            if include_iocs
            else None
        )
        payload = export_clusters_to_stix2(clusters, iocs_by_cluster=iocs_map, tlp=tlp)
        label = f"{len(clusters)} cluster(s) ({len(payload.get('objects', []))} STIX objects)"

    rendered = json.dumps(payload, indent=2)
    if output:
        output.write_text(rendered, encoding="utf-8")
        click.echo(f"Wrote STIX 2.1 bundle for {label} to {output}")
    else:
        click.echo(rendered)


# ---- Watchlist Alerts Subcommands ----


@cli.group("alerts")
def cmd_alerts() -> None:
    """Manage custom watchlist alerting rules and inspect triggered alerts."""


@cmd_alerts.command("list-rules")
@click.pass_context
def alerts_list_rules(ctx: click.Context) -> None:
    db = _get_db(ctx)
    rules = db.list_alert_rules()
    if not rules:
        click.echo("No alerting rules configured. Run `astic alerts seed-starters` or `add-rule`.")
        return
    click.echo(f"{'ID':>3}  {'ST':2}  {'HITS':4}  {'NAME':34}  {'CRITERIA'}")
    click.echo("-" * 92)
    for r in rules:
        st = "ON" if r.enabled else "--"
        parts = []
        if r.kev_only:
            parts.append("KEV")
        if r.min_cvss is not None:
            parts.append(f"CVSS>={r.min_cvss}")
        if r.min_epss is not None:
            parts.append(f"EPSS>={r.min_epss*100:.0f}%")
        if r.min_priority is not None:
            parts.append(f"Score>={r.min_priority:.0f}")
        if r.vendors:
            parts.append("Vendors:" + ",".join(r.vendors[:3]))
        if r.keywords:
            parts.append("KW:" + ",".join(r.keywords[:3]))
        if r.attack_vectors:
            parts.append("Vec:" + ",".join(r.attack_vectors[:2]))
        click.echo(f"{r.id:>3}  {st:2}  {r.trigger_count:4d}  {r.name[:34]:34}  {'; '.join(parts) or 'All'}")


@cmd_alerts.command("add-rule")
@click.option("--name", required=True)
@click.option("--description", default="")
@click.option("--vendors", default="", help="Comma-separated vendor names (e.g. Fortinet,Cisco).")
@click.option("--keywords", default="", help="Comma-separated product/keyword filters.")
@click.option("--vectors", default="", help="Comma-separated attack vectors.")
@click.option("--actors", default="", help="Comma-separated threat actor names.")
@click.option("--min-priority", type=float, default=None)
@click.option("--min-cvss", type=float, default=None)
@click.option("--min-epss", type=float, default=None, help="Minimum EPSS probability (0.0-1.0).")
@click.option("--kev-only", is_flag=True)
@click.option("--webhook", default=None, help="Optional Slack/Discord webhook for rule alerts.")
@click.option("--email-to", default="", help="Optional comma-separated recipient emails.")
@click.pass_context
def alerts_add_rule(
    ctx: click.Context,
    name: str,
    description: str,
    vendors: str,
    keywords: str,
    vectors: str,
    actors: str,
    min_priority: float | None,
    min_cvss: float | None,
    min_epss: float | None,
    kev_only: bool,
    webhook: str | None,
    email_to: str,
) -> None:
    db = _get_db(ctx)
    split_csv = lambda s: [x.strip() for x in s.split(",") if x.strip()]
    try:
        rule = db.create_alert_rule(
            AlertRuleCreate(
                name=name,
                description=description,
                vendors=split_csv(vendors),
                keywords=split_csv(keywords),
                attack_vectors=split_csv(vectors),
                threat_actors=split_csv(actors),
                min_priority=min_priority,
                min_cvss=min_cvss,
                min_epss=min_epss,
                kev_only=kev_only,
                webhook_url=webhook,
                email_to=split_csv(email_to),
            )
        )
    except sqlite3.IntegrityError:
        click.echo("Error: an alert rule with that name already exists.", err=True)
        raise SystemExit(1)
    eval_res = evaluate_alert_rules(db, notify=False)
    click.echo(f"Created alert rule [{rule.id}] {rule.name} ({eval_res.new_alerts} immediate match(es)).")


@cmd_alerts.command("remove-rule")
@click.argument("rule_id", type=int)
@click.pass_context
def alerts_remove_rule(ctx: click.Context, rule_id: int) -> None:
    db = _get_db(ctx)
    if not db.delete_alert_rule(rule_id):
        click.echo(f"Error: alert rule {rule_id} not found.", err=True)
        raise SystemExit(1)
    click.echo(f"Removed alert rule [{rule_id}].")


@cmd_alerts.command("seed-starters")
@click.pass_context
def alerts_seed_starters(ctx: click.Context) -> None:
    db = _get_db(ctx)
    added = seed_starter_alert_rules(db)
    eval_res = evaluate_alert_rules(db, notify=False)
    click.echo(f"Added {added} starter watchlist rule(s); triggered {eval_res.new_alerts} new alert(s).")


@cmd_alerts.command("evaluate")
@click.option("--notify", is_flag=True, help="Dispatch configured webhooks/emails for new matches.")
@click.pass_context
def alerts_evaluate(ctx: click.Context, notify: bool) -> None:
    db = _get_db(ctx)
    res = evaluate_alert_rules(db, notify=notify)
    click.echo(
        f"Evaluated {res.rules_evaluated} rule(s): {res.new_alerts} new alert(s), "
        f"{res.notifications_sent} notification(s) sent."
    )


@cmd_alerts.command("events")
@click.option("--unread-only", is_flag=True, help="Show only unacknowledged alerts.")
@click.option("--limit", default=25, show_default=True)
@click.pass_context
def alerts_events(ctx: click.Context, unread_only: bool, limit: int) -> None:
    db = _get_db(ctx)
    events = db.list_alert_events(unacknowledged_only=unread_only, limit=limit)
    if not events:
        click.echo("No watchlist alerts found.")
        return
    for e in events:
        ack = "ACK" if e.acknowledged else "NEW"
        click.echo(
            f"[{e.id:>3}] [{ack}] [{e.severity_tier.upper():8s} {e.priority_score:4.0f}] "
            f"{e.rule_name} -> {e.cluster_title}"
        )
        click.echo(f"      Matched: {' • '.join(e.matched_reasons)}")


@cmd_alerts.command("ack")
@click.argument("event_id", required=False, type=int)
@click.option("--all", "ack_all", is_flag=True, help="Acknowledge all unread alerts.")
@click.pass_context
def alerts_ack(ctx: click.Context, event_id: int | None, ack_all: bool) -> None:
    db = _get_db(ctx)
    if ack_all:
        count = db.acknowledge_all_alerts()
        click.echo(f"Acknowledged {count} alert(s).")
        return
    if event_id is None:
        click.echo("Provide an event_id or pass --all.", err=True)
        raise SystemExit(1)
    if not db.acknowledge_alert_event(event_id):
        click.echo(f"Error: alert event {event_id} not found.", err=True)
        raise SystemExit(1)
    click.echo(f"Acknowledged alert [{event_id}].")


# ---- Users, MFA & Okta CLI Subcommands ----


@cli.group("users")
def cmd_users() -> None:
    """Manage ASTIC users, MFA resets, sessions, and Okta SSO status."""


@cmd_users.command("list")
@click.pass_context
def users_list(ctx: click.Context) -> None:
    db = _get_db(ctx)
    users = db.list_users()
    if not users:
        click.echo("No users created yet. Sign in via the web UI to bootstrap the first admin, or run `astic users create`.")
        return
    click.echo(f"{'ID':>3}  {'ROLE':8}  {'PROV':6}  {'MFA':4}  {'ACT':3}  {'EMAIL'}")
    click.echo("-" * 74)
    for u in users:
        click.echo(
            f"{u.id:>3}  {u.role:8}  {u.auth_provider:6}  "
            f"{'ON' if u.mfa_enabled else 'OFF':4}  {'YES' if u.is_active else 'NO':3}  {u.email} ({u.display_name})"
        )


@cmd_users.command("create")
@click.option("--email", required=True)
@click.option("--name", "display_name", required=True)
@click.option("--password", prompt=True, hide_input=True, confirmation_prompt=True)
@click.option("--admin", is_flag=True, help="Grant administrator role.")
@click.pass_context
def users_create(ctx: click.Context, email: str, display_name: str, password: str, admin: bool) -> None:
    if len(password) < 10:
        click.echo("Error: password must be at least 10 characters.", err=True)
        raise SystemExit(1)
    db = _get_db(ctx)
    try:
        user = db.create_user(
            email=email,
            display_name=display_name,
            role="admin" if (admin or db.count_users() == 0) else "analyst",
            auth_provider="local",
            password_hash=hash_password(password),
        )
    except sqlite3.IntegrityError:
        click.echo("Error: a user with that email already exists.", err=True)
        raise SystemExit(1)
    click.echo(f"Created {user.role} user [{user.id}] {user.email}.")


@cmd_users.command("reset-mfa")
@click.option("--email", required=True)
@click.pass_context
def users_reset_mfa(ctx: click.Context, email: str) -> None:
    db = _get_db(ctx)
    row = db.get_user_row_by_email(email)
    if not row:
        click.echo(f"Error: user '{email}' not found.", err=True)
        raise SystemExit(1)
    db.update_user_fields(
        row["id"],
        mfa_enabled=False,
        mfa_secret_enc=None,
        mfa_pending_secret_enc=None,
        mfa_last_step=None,
        recovery_codes_json="[]",
    )
    click.echo(f"Reset TOTP MFA for {row['email']}.")


@cmd_users.command("revoke-sessions")
@click.option("--email", required=True)
@click.pass_context
def users_revoke_sessions(ctx: click.Context, email: str) -> None:
    db = _get_db(ctx)
    row = db.get_user_row_by_email(email)
    if not row:
        click.echo(f"Error: user '{email}' not found.", err=True)
        raise SystemExit(1)
    count = db.revoke_other_sessions(row["id"], keep_session_id=None)
    click.echo(f"Revoked {count} active session(s) for {row['email']}.")


@cmd_users.command("okta-status")
@click.pass_context
def users_okta_status(ctx: click.Context) -> None:
    db = _get_db(ctx)
    cfg = get_okta_config_out(db)
    click.echo(f"Okta OIDC SSO: {'ENABLED' if cfg.enabled else 'NOT CONFIGURED'}")
    click.echo(f"  Issuer:         {cfg.issuer or '—'}")
    click.echo(f"  Client ID:      {cfg.client_id or '—'}")
    click.echo(f"  Client Secret:  {'Configured' if cfg.has_client_secret else 'PKCE public mode'}")
    click.echo(f"  Redirect URI:   {cfg.redirect_uri or 'Auto (<origin>/api/auth/okta/callback)'}")
    click.echo(f"  Admin Group:    {cfg.admin_group or '—'}")
    click.echo(f"  Trust Okta MFA: {cfg.trust_idp_mfa}")


# ---- Expiring IOCs, Adversary Activity & Draft CQL Hunt CLI ----


@cli.group("iocs")
def cmd_iocs() -> None:
    """Manage short-lived expiring IOCs (abuse.ch ThreatFox, URLhaus, MalwareBazaar, LOLDrivers)."""


@cmd_iocs.command("list")
@click.option("--type", "ioc_type", default=None, type=click.Choice(["sha256", "md5", "sha1", "ip", "domain", "url"]))
@click.option("--include-expired", is_flag=True, help="Include expired/revoked indicators.")
@click.option("--limit", default=40, show_default=True, type=int)
@click.pass_context
def iocs_list(ctx: click.Context, ioc_type: str | None, include_expired: bool, limit: int) -> None:
    db = _get_db(ctx)
    items = db.list_iocs(ioc_type=ioc_type, include_expired=include_expired, limit=limit)
    if not items:
        click.echo("No matching IOCs found.")
        return
    click.echo(f"{'ID':>4}  {'ST':7}  {'TYPE':6}  {'CONF':4}  {'EXPIRES':10}  {'FAMILY':20}  VALUE")
    click.echo("-" * 92)
    for i in items:
        click.echo(
            f"{i.id:>4}  {i.status.upper():7}  {i.ioc_type:6}  {i.confidence:>3}%  {i.expires_at[:10]}  {(i.malware_family or '—')[:20]:20}  {i.value[:48]}"
        )


@cmd_iocs.command("add")
@click.option("--type", "ioc_type", required=True, type=click.Choice(["sha256", "md5", "sha1", "ip", "domain", "url"]))
@click.option("--value", required=True, help="Indicator value.")
@click.option("--confidence", default=80, show_default=True, type=int)
@click.option("--family", default=None, help="Associated malware family or tool.")
@click.option("--actor", default=None, help="Associated threat actor.")
@click.option("--ttl", "ttl_days", default=None, type=int, help="Expiry TTL in days (defaults by Pyramid of Pain type).")
@click.pass_context
def iocs_add(
    ctx: click.Context,
    ioc_type: str,
    value: str,
    confidence: int,
    family: str | None,
    actor: str | None,
    ttl_days: int | None,
) -> None:
    db = _get_db(ctx)
    created = db.upsert_ioc(
        IOCCreate(
            ioc_type=ioc_type,  # type: ignore[arg-type]
            value=value,
            confidence=confidence,
            malware_family=family,
            threat_actor=actor,
            ttl_days=ttl_days,
        )
    )
    click.echo(f"Saved IOC [{created.id}] ({created.ioc_type}) {created.value} — expires {created.expires_at}")


@cmd_iocs.command("expire")
@click.pass_context
def iocs_expire(ctx: click.Context) -> None:
    db = _get_db(ctx)
    count = db.expire_stale_iocs()
    click.echo(f"Marked {count} stale IOC(s) as expired.")


@cli.command("hunt-cql")
@click.argument("cluster_id", type=int)
@click.option("--llm", is_flag=True, help="Optionally refine draft CQL using configured ASTIC_LLM_API_KEY.")
@click.pass_context
def cmd_hunt_cql(ctx: click.Context, cluster_id: int, llm: bool) -> None:
    """Generate a draft CrowdStrike LogScale CQL hunt query for a threat cluster."""
    db = _get_db(ctx)
    cluster = db.get_cluster(cluster_id)
    if not cluster:
        click.echo(f"Error: cluster {cluster_id} not found.", err=True)
        raise SystemExit(1)
    hunt = generate_cql_hunt_for_cluster(db, cluster, allow_llm=llm)
    click.echo(f"# {hunt.title}")
    click.echo(f"Hypothesis: {hunt.hypothesis}")
    click.echo(f"Focus: {hunt.pyramid_focus} | Data Sources: {', '.join(hunt.data_sources)}")
    click.echo("\n--- Behavioral CQL Hunt ---")
    click.echo(hunt.cql_query)
    if hunt.ioc_sweep_cql:
        click.echo("\n--- Short-Lived Active IOC Sweep CQL ---")
        click.echo(hunt.ioc_sweep_cql)


@cli.command("export-site")
@click.option("--out", "out_dir", type=click.Path(path_type=Path), default=Path("_site"), show_default=True, help="Output directory for the offline static snapshot bundle.")
@click.option("--fallback-demo/--no-fallback-demo", default=True, show_default=True, help="Seed demo dataset if the database has no clusters yet.")
@click.option("--max-clusters", default=150, show_default=True, type=int, help="Maximum clusters to include in static snapshot.")
@click.option("--mode", "source_mode", default="live", show_default=True, type=click.Choice(["live", "demo"]), help="Snapshot mode label displayed in the static snapshot banner.")
@click.pass_context
def cmd_export_site(
    ctx: click.Context,
    out_dir: Path,
    fallback_demo: bool,
    max_clusters: int,
    source_mode: str,
) -> None:
    """Export a self-contained offline static snapshot of the ASTIC UI and live JSON data."""
    db = _get_db(ctx)
    res = export_static_site(
        db,
        out_dir=out_dir,
        fallback_demo=fallback_demo,
        max_clusters=max_clusters,
        source_mode=source_mode,
    )
    click.echo(
        f"Exported ASTIC static site ({res['source_mode']}) to {res['out_dir']}: "
        f"{res['clusters']} clusters, {res['sources']} sources, {res['alerts']} alerts."
    )


@cli.command("serve")
@click.option("--host", default="127.0.0.1", show_default=True)
@click.option("--port", default=8000, show_default=True, type=int)
@click.option("--no-scheduler", is_flag=True, help="Disable automatic background polling scheduler.")
@click.option("--no-auth", is_flag=True, help="Disable authentication for trusted local-only use.")
@click.pass_context
def cmd_serve(ctx: click.Context, host: str, port: int, no_scheduler: bool, no_auth: bool) -> None:
    """Start the FastAPI backend, background polling scheduler, auth, and built-in ASTIC web UI."""
    db_path = ctx.obj.get("db_path") if ctx.obj else None
    application = create_app(
        db_path=db_path,
        enable_scheduler=not no_scheduler,
        auth_enabled=not no_auth,
    )
    uvicorn.run(application, host=host, port=port, log_level="info")


if __name__ == "__main__":
    cli()

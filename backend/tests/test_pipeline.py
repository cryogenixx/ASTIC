from __future__ import annotations

import json
import socket
import tempfile
import threading
import time
import unittest
from pathlib import Path

import urllib3
import uvicorn

from astic.api import create_app
from astic.briefing import generate_briefing, render_terminal_briefing
from astic.clustering import rebuild_clusters
from astic.database import Database
from astic.demo_data import seed_demo_data
from astic.enrichment import compute_exploit_maturity
from astic.extraction import extract_entities
from astic.ingestion import parse_cisa_kev_json, parse_xml_feed
from astic.models import BriefingRequest, SourceCreate, SourceUpdate


SAMPLE_RSS = b"""<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0">
  <channel>
    <title>Mock Threat Feed</title>
    <item>
      <title>Critical Auth Bypass CVE-2026-99999 Actively Exploited in FortiGate VPN</title>
      <link>https://example.com/forti-99999</link>
      <description>Fortinet warns of unauthenticated authentication bypass leading to remote code execution (T1190). Actively exploited in the wild.</description>
      <pubDate>Sat, 19 Dec 2026 12:00:00 GMT</pubDate>
      <guid>item-99999</guid>
    </item>
  </channel>
</rss>
"""

SAMPLE_ATOM = b"""<?xml version="1.0" encoding="utf-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <title>SigmaHQ Releases</title>
  <entry>
    <id>tag:github.com,2026:Release/1</id>
    <title>SigmaHQ r2026-12: New Sigma Rules for ClickFix and BYOVD</title>
    <link rel="alternate" href="https://github.com/SigmaHQ/sigma/releases/tag/r2026-12" />
    <updated>2026-12-19T10:30:00Z</updated>
    <summary>Adds detection rules for PowerShell ClickFix lures (T1059.001).</summary>
  </entry>
</feed>
"""

SAMPLE_KEV_JSON = json.dumps(
    {
        "title": "CISA KEV Catalog",
        "vulnerabilities": [
            {
                "cveID": "CVE-2026-99999",
                "vendorProject": "Fortinet",
                "product": "FortiOS",
                "vulnerabilityName": "FortiOS Authentication Bypass",
                "dateAdded": "2026-12-19",
                "shortDescription": "Pre-auth bypass on SSL-VPN interface.",
                "requiredAction": "Apply mitigations per vendor instructions.",
                "dueDate": "2027-01-09",
                "knownRansomwareCampaignUse": "Known",
            }
        ],
    }
).encode("utf-8")


class ASTICPipelineTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmpdir.name) / "test.db"
        self.db = Database(db_path=self.db_path)

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def test_default_sources_and_crud(self) -> None:
        sources = self.db.list_sources()
        self.assertGreaterEqual(len(sources), 20)

        created = self.db.create_source(
            SourceCreate(
                name="Custom CERT Feed",
                url="https://cert.example.org/rss.xml",
                category="gov_bulletin",
                trust_weight=1.4,
                tags=["cert", "custom"],
            )
        )
        self.assertEqual(created.name, "Custom CERT Feed")
        self.assertTrue(created.enabled)

        updated = self.db.update_source(
            created.id,
            SourceUpdate(name="Renamed CERT Feed", enabled=False, trust_weight=1.6),
        )
        self.assertIsNotNone(updated)
        assert updated is not None
        self.assertEqual(updated.name, "Renamed CERT Feed")
        self.assertFalse(updated.enabled)
        self.assertAlmostEqual(updated.trust_weight, 1.6)

        self.assertTrue(self.db.delete_source(created.id))
        self.assertIsNone(self.db.get_source(created.id))

    def test_feed_parsers_rss_atom_kev(self) -> None:
        rss_title, rss_items = parse_xml_feed(SAMPLE_RSS)
        self.assertEqual(rss_title, "Mock Threat Feed")
        self.assertEqual(len(rss_items), 1)
        self.assertIn("CVE-2026-99999", rss_items[0]["title"])

        atom_title, atom_items = parse_xml_feed(SAMPLE_ATOM)
        self.assertEqual(atom_title, "SigmaHQ Releases")
        self.assertEqual(len(atom_items), 1)
        self.assertEqual(atom_items[0]["url"], "https://github.com/SigmaHQ/sigma/releases/tag/r2026-12")

        kev_title, kev_items, kev_map = parse_cisa_kev_json(SAMPLE_KEV_JSON)
        self.assertEqual(kev_title, "CISA KEV Catalog")
        self.assertEqual(len(kev_items), 1)
        self.assertIn("CVE-2026-99999", kev_map)

    def test_entity_extraction_and_maturity(self) -> None:
        ent = extract_entities(
            "Fortinet zero-day CVE-2026-99999 actively exploited by RansomHub",
            "Pre-auth authentication bypass leading to remote code execution (T1190, T1059.001).",
            "https://example.com/advisory",
            source_category="vendor_advisory",
        )
        self.assertEqual(ent.cves, ["CVE-2026-99999"])
        self.assertIn("T1190", ent.mitre_techniques)
        self.assertIn("T1059.001", ent.mitre_techniques)
        self.assertIn("Fortinet", ent.vendors)
        self.assertIn("RansomHub", ent.threat_actors)
        self.assertIn("active_exploitation", ent.exploit_signals)

        self.assertEqual(compute_exploit_maturity(in_kev=True), "weaponized_kev")
        self.assertEqual(compute_exploit_maturity(epss_score=0.82), "active_exploitation")
        self.assertEqual(compute_exploit_maturity(article_signals=["poc_available"]), "poc_available")
        self.assertEqual(compute_exploit_maturity(has_cvss=True, epss_score=0.02), "unproven")

    def test_demo_clustering_scoring_and_briefing(self) -> None:
        res = seed_demo_data(self.db)
        self.assertEqual(res["articles_seeded"], 23)
        self.assertLessEqual(res["clusters_built"], 13)  # Multi-source stories must correlate!

        clusters = self.db.list_clusters(sort="priority")
        self.assertGreaterEqual(len(clusters), 9)

        # Top cluster should be the CISA KEV Fortinet CVE-2026-21410 corroborated across 4 sources
        top = clusters[0]
        self.assertIn("CVE-2026-21410", top.cves)
        self.assertTrue(top.has_kev)
        self.assertEqual(top.exploit_maturity, "weaponized_kev")
        self.assertEqual(top.source_count, 4)
        self.assertEqual(top.severity_tier, "critical")
        self.assertAlmostEqual(top.max_cvss or 0.0, 9.8)

        # Supply chain cluster (no CVE) should still correlate all 3 npm/PyPI CI/CD articles via vector + TF-IDF
        sc_clusters = [c for c in clusters if c.primary_attack_vector == "Supply Chain Compromise"]
        self.assertEqual(len(sc_clusters), 1)
        self.assertEqual(sc_clusters[0].source_count, 3)

        # Daily (24h), 3-Day Trend (72h), and Weekly (7d) digests have distinct counts & period-over-period analytics
        daily = generate_briefing(self.db, BriefingRequest(cadence="daily", format="markdown"))
        trend_3d = generate_briefing(self.db, BriefingRequest(cadence="trend_3d", format="html"))
        weekly = generate_briefing(self.db, BriefingRequest(cadence="weekly", format="markdown"))

        self.assertEqual(daily.window_hours, 24)
        self.assertEqual(trend_3d.window_hours, 72)
        self.assertEqual(weekly.window_hours, 168)
        self.assertLess(daily.cluster_count, trend_3d.cluster_count)
        self.assertLess(trend_3d.cluster_count, weekly.cluster_count)

        assert trend_3d.analytics is not None
        self.assertGreater(trend_3d.analytics.previous_clusters, 0)
        self.assertTrue(len(trend_3d.analytics.trending_vectors) > 0)
        self.assertIn("<!doctype html>", trend_3d.content.lower())
        self.assertIn("3-Day Threat Trend Report", trend_3d.content)
        self.assertIn("Weekly Cyber Intelligence Digest", weekly.content)

        term_brief = render_terminal_briefing(
            trend_3d.clusters,
            window_hours=72,
            analytics=trend_3d.analytics,
            use_color=False,
        )
        self.assertIn("3-DAY THREAT TREND REPORT", term_brief)
        self.assertIn("ATTACK VECTOR MOMENTUM", term_brief)

    def test_fastapi_endpoints_end_to_end(self) -> None:
        app = create_app(db_path=self.db_path, enable_scheduler=False, auth_enabled=False)

        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        sock.close()

        config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error")
        server = uvicorn.Server(config)
        thread = threading.Thread(target=server.run, daemon=True)
        thread.start()

        base = f"http://127.0.0.1:{port}"
        http = urllib3.PoolManager()
        for _ in range(40):
            try:
                if http.request("GET", f"{base}/api/health").status == 200:
                    break
            except Exception:
                time.sleep(0.05)

        try:
            self.assertEqual(http.request("GET", f"{base}/api/health").status, 200)

            # Seed demo via API
            seed_resp = http.request("POST", f"{base}/api/demo/seed")
            self.assertEqual(seed_resp.status, 200)
            self.assertGreater(json.loads(seed_resp.data)["clusters_built"], 0)

            # Source CRUD via API
            add_resp = http.request(
                "POST",
                f"{base}/api/sources",
                body=json.dumps(
                    {
                        "name": "API Test Feed",
                        "url": "https://test.sec.example/feed.xml",
                        "category": "tradecraft",
                        "trust_weight": 1.3,
                        "tags": ["test"],
                    }
                ).encode("utf-8"),
                headers={"Content-Type": "application/json"},
            )
            self.assertEqual(add_resp.status, 201)
            sid = json.loads(add_resp.data)["id"]

            # Duplicate URL rejected with 409
            dup_resp = http.request(
                "POST",
                f"{base}/api/sources",
                body=json.dumps(
                    {"name": "Dup", "url": "https://test.sec.example/feed.xml", "category": "news"}
                ).encode("utf-8"),
                headers={"Content-Type": "application/json"},
            )
            self.assertEqual(dup_resp.status, 409)

            # Update source
            upd_resp = http.request(
                "PUT",
                f"{base}/api/sources/{sid}",
                body=json.dumps({"enabled": False, "trust_weight": 1.5}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
            )
            self.assertEqual(upd_resp.status, 200)
            self.assertFalse(json.loads(upd_resp.data)["enabled"])

            # Delete source
            del_resp = http.request("DELETE", f"{base}/api/sources/{sid}")
            self.assertEqual(del_resp.status, 204)

            # Filter clusters by KEV only & min CVSS
            kev_resp = http.request("GET", f"{base}/api/clusters?kev_only=true&min_cvss=8.5")
            kev_clusters = json.loads(kev_resp.data)
            self.assertGreaterEqual(len(kev_clusters), 2)
            self.assertTrue(all(c["has_kev"] and (c["max_cvss"] or 0) >= 8.5 for c in kev_clusters))

            # Digest endpoints: daily, 3d trend, weekly (Markdown & HTML)
            for cadence, expected_hours in (("daily", 24), ("trend_3d", 72), ("weekly", 168)):
                resp = http.request("GET", f"{base}/api/digests/{cadence}?format=html")
                self.assertEqual(resp.status, 200)
                body = json.loads(resp.data)
                self.assertEqual(body["window_hours"], expected_hours)
                self.assertIsNotNone(body["analytics"])
                self.assertIn("<!doctype html>", body["html_content"].lower())

            # Briefing POST endpoint
            brief_resp = http.request(
                "POST",
                f"{base}/api/briefing",
                body=json.dumps({"cadence": "weekly", "format": "markdown"}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
            )
            self.assertEqual(brief_resp.status, 200)
            self.assertIn(
                "Weekly Cyber Intelligence Digest",
                json.loads(brief_resp.data)["content"],
            )

            # MISP export (single cluster Event & multi-event bundle)
            clusters_all = json.loads(http.request("GET", f"{base}/api/clusters").data)
            top_id = clusters_all[0]["id"]
            misp_single = json.loads(
                http.request("GET", f"{base}/api/export/misp?cluster_id={top_id}&tlp=tlp:amber").data
            )
            self.assertIn("Event", misp_single)
            event = misp_single["Event"]
            self.assertTrue(any(t["name"] == "tlp:amber" for t in event["Tag"]))
            self.assertTrue(any(t["name"] == 'cisa:kev="true"' for t in event["Tag"]))
            self.assertTrue(any(o["name"] == "vulnerability" for o in event["Object"]))

            misp_bundle = json.loads(
                http.request("GET", f"{base}/api/export/misp?hours=168&kev_only=true").data
            )
            self.assertGreaterEqual(misp_bundle["event_count"], 2)

            # Custom Watchlist Alert Rules CRUD, matching, deduplication & ack
            rule_resp = http.request(
                "POST",
                f"{base}/api/alerts/rules",
                body=json.dumps(
                    {
                        "name": "Cisco Telecom Espionage Watchlist",
                        "vendors": ["Cisco"],
                        "threat_actors": ["Salt Typhoon"],
                        "min_cvss": 8.5,
                    }
                ).encode("utf-8"),
                headers={"Content-Type": "application/json"},
            )
            self.assertEqual(rule_resp.status, 201)
            rule_data = json.loads(rule_resp.data)
            rule_id = rule_data["id"]
            self.assertGreaterEqual(rule_data["trigger_count"], 1)

            # Re-evaluating should deduplicate (0 new alerts for same cluster)
            eval_resp = json.loads(
                http.request(
                    "POST",
                    f"{base}/api/alerts/evaluate",
                    body=json.dumps({"notify": False}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                ).data
            )
            self.assertEqual(eval_resp["new_alerts"], 0)

            events = json.loads(http.request("GET", f"{base}/api/alerts/events?rule_id={rule_id}").data)
            self.assertEqual(len(events), 1)
            self.assertIn("Salt Typhoon", " ".join(events[0]["matched_reasons"]))

            # Acknowledge alert & delete custom rule
            ack_resp = http.request("POST", f"{base}/api/alerts/events/{events[0]['id']}/ack")
            self.assertEqual(ack_resp.status, 200)
            del_rule = http.request("DELETE", f"{base}/api/alerts/rules/{rule_id}")
            self.assertEqual(del_rule.status, 204)

            # Scheduler status & toggle
            sched = json.loads(http.request("GET", f"{base}/api/scheduler").data)
            self.assertIn("due_source_count", sched)
            stopped = json.loads(http.request("POST", f"{base}/api/scheduler/stop").data)
            self.assertFalse(stopped["running"])
        finally:
            server.should_exit = True
            thread.join(timeout=3)

    def test_static_site_export(self) -> None:
        from astic.static_site import export_static_site

        out_dir = Path(self.tmpdir.name) / "pages_site"
        summary = export_static_site(self.db, out_dir, fallback_demo=True, source_mode="demo")
        self.assertGreaterEqual(summary["clusters"], 10)
        self.assertEqual(summary["sources"], 23)
        self.assertTrue((out_dir / "index.html").exists())
        self.assertTrue((out_dir / ".nojekyll").exists())
        self.assertTrue((out_dir / "static" / "app.js").exists())
        self.assertTrue((out_dir / "static" / "styles.css").exists())
        self.assertTrue((out_dir / "digests" / "trend_3d.md").exists())
        self.assertTrue((out_dir / "digests" / "trend_3d.html").exists())
        self.assertTrue((out_dir / "digests" / "misp-bundle.json").exists())

        html = (out_dir / "index.html").read_text(encoding="utf-8")
        self.assertIn("window.ASTIC_STATIC_MODE = true;", html)
        self.assertIn('href="./static/styles.css"', html)
        self.assertNotIn('href="/static/styles.css"', html)

        clusters = json.loads((out_dir / "api-data" / "clusters.json").read_text(encoding="utf-8"))
        digests = json.loads((out_dir / "api-data" / "digests.json").read_text(encoding="utf-8"))
        self.assertGreaterEqual(len(clusters), 10)
        self.assertSetEqual(set(digests.keys()), {"daily", "trend_3d", "weekly"})


if __name__ == "__main__":
    unittest.main()

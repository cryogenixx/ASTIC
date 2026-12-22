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
        from astic.default_feeds import DEFAULT_FEEDS
        from astic.static_site import export_static_site

        out_dir = Path(self.tmpdir.name) / "pages_site"
        summary = export_static_site(self.db, out_dir, fallback_demo=True, source_mode="demo")
        self.assertGreaterEqual(summary["clusters"], 10)
        self.assertEqual(summary["sources"], len(DEFAULT_FEEDS))
        self.assertTrue((out_dir / "index.html").exists())
        self.assertTrue((out_dir / ".nojekyll").exists())
        self.assertTrue((out_dir / "static" / "app.js").exists())
        self.assertTrue((out_dir / "static" / "styles.css").exists())
        self.assertTrue((out_dir / "digests" / "trend_3d.md").exists())
        self.assertTrue((out_dir / "digests" / "trend_3d.html").exists())
        self.assertTrue((out_dir / "digests" / "misp-bundle.json").exists())
        self.assertTrue((out_dir / "api-data" / "iocs.json").exists())
        self.assertTrue((out_dir / "api-data" / "adversary.json").exists())
        self.assertTrue((out_dir / "api-data" / "hunts.json").exists())

        html = (out_dir / "index.html").read_text(encoding="utf-8")
        self.assertIn("window.ASTIC_STATIC_MODE = true;", html)
        self.assertIn('href="./static/styles.css"', html)
        self.assertNotIn('href="/static/styles.css"', html)

        clusters = json.loads((out_dir / "api-data" / "clusters.json").read_text(encoding="utf-8"))
        digests = json.loads((out_dir / "api-data" / "digests.json").read_text(encoding="utf-8"))
        hunts = json.loads((out_dir / "api-data" / "hunts.json").read_text(encoding="utf-8"))
        self.assertGreaterEqual(len(clusters), 10)
        self.assertSetEqual(set(digests.keys()), {"daily", "trend_3d", "weekly"})
        self.assertGreaterEqual(len(hunts), 10)

    def test_adversary_iocs_expiry_and_cql_hunts(self) -> None:
        from astic.hunt_cql import generate_cql_hunt_for_cluster
        from astic.intel_feeds import (
            parse_loldrivers_json,
            parse_lolrmm_json,
            parse_malwarebazaar_csv,
            parse_ransomware_live_json,
            parse_threatfox_json,
            parse_urlhaus_json,
        )
        from astic.misp_export import export_clusters_to_misp
        from astic.models import OrgWatchProfileUpdate

        # 1. Structured feed parsers
        _, r_entries, victims = parse_ransomware_live_json(
            json.dumps(
                [{"victim": "Acme FinTech", "group": "RansomHub", "activity": "Financial", "country": "US", "discovered": "2026-12-19 10:00:00"}]
            ).encode()
        )
        self.assertEqual(len(victims), 1)
        self.assertEqual(len(r_entries), 1)

        _, drv_entries, drv_iocs = parse_loldrivers_json(
            json.dumps(
                [{"Id": "drv-1", "Category": "vulnerable driver", "Created": "2026-12-18", "CVE": ["CVE-2026-99999"], "KnownVulnerableSamples": [{"Filename": "rtcore64.sys", "SHA256": "a" * 64}]}]
            ).encode()
        )
        self.assertEqual(len(drv_entries), 1)
        self.assertEqual(len(drv_iocs), 1)
        self.assertEqual(drv_iocs[0].ttl_days, 180)

        _, rmm_entries = parse_lolrmm_json(json.dumps([{"Name": "AnyDesk", "Description": "RMM tool"}]).encode())
        self.assertEqual(len(rmm_entries), 1)

        _, _, tf_iocs = parse_threatfox_json(
            json.dumps({"1": [{"ioc_type": "ip:port", "ioc_value": "198.51.100.22:443", "confidence_level": 90, "malware_printable": "Lumma", "tags": ["c2"]}]}).encode()
        )
        self.assertEqual(len(tf_iocs), 1)
        self.assertEqual(tf_iocs[0].ioc_type, "ip")
        self.assertEqual(tf_iocs[0].value, "198.51.100.22")
        self.assertEqual(tf_iocs[0].ttl_days, 7)

        _, _, uh_iocs = parse_urlhaus_json(
            json.dumps({"1": [{"url": "https://bad.example/drop.exe", "url_status": "online", "tags": ["lumma"]}]}).encode()
        )
        self.assertEqual(len(uh_iocs), 1)
        self.assertEqual(uh_iocs[0].ttl_days, 14)

        _, _, mb_iocs = parse_malwarebazaar_csv(
            (f'# header\n"2026-12-19 12:00:00","{"b" * 64}","md5","sha1","rep","file.exe","exe","mime","Lumma"\n').encode()
        )
        self.assertEqual(len(mb_iocs), 1)
        self.assertEqual(mb_iocs[0].malware_family, "Lumma")

        # 2. Demo data expiry, org profile sector matching, CQL hunt & MISP active IOCs
        seed_demo_data(self.db)
        active_iocs = self.db.list_iocs(include_expired=False)
        all_iocs = self.db.list_iocs(include_expired=True)
        self.assertEqual(len(active_iocs), 8)
        self.assertEqual(len(all_iocs), 10)
        self.assertTrue(all(not i.is_expired for i in active_iocs))

        self.db.update_org_watch_profile(OrgWatchProfileUpdate(sectors=["Healthcare"], org_domains=["corp.example"], peer_keywords=[]))
        hc_victims = self.db.list_ransomware_victims(profile_only=True)
        self.assertEqual(len(hc_victims), 1)
        self.assertEqual(hc_victims[0].sector, "Healthcare")

        clusters = self.db.list_clusters(limit=20)
        fortinet = next(c for c in clusters if "CVE-2026-21410" in c.cves)
        hunt = generate_cql_hunt_for_cluster(self.db, fortinet)
        self.assertIn("#event_simpleName=", hunt.cql_query)
        self.assertIsNotNone(hunt.ioc_sweep_cql)
        self.assertIn("185.220.101.47", hunt.ioc_sweep_cql or "")
        self.assertNotIn("45.141.87.19", hunt.ioc_sweep_cql or "")  # expired IP excluded!

        misp_ev = export_clusters_to_misp(
            [fortinet],
            single_event=True,
            iocs_by_cluster={fortinet.id: self.db.list_active_iocs_for_cluster(fortinet)},
        )
        attr_vals = [a["value"] for a in misp_ev["Event"]["Attribute"]]
        self.assertIn("185.220.101.47", attr_vals)
        self.assertNotIn("45.141.87.19", attr_vals)

        recent_list = self.db.list_clusters(sort="recent", limit=20)
        self.assertEqual(
            [c.last_seen for c in recent_list],
            sorted([c.last_seen for c in recent_list], reverse=True),
        )
        newest_list = self.db.list_clusters(sort="newest", limit=20)
        self.assertEqual(
            [c.first_seen for c in newest_list],
            sorted([c.first_seen for c in newest_list], reverse=True),
        )

    def test_abusech_auth_key_migration_and_open_ioc_parsers(self) -> None:
        import json
        import os
        from astic.ingestion import test_feed
        from astic.intel_feeds import (
            parse_malwarebazaar_json,
            parse_text_ip_list,
            parse_text_url_list,
        )

        # 1. Keyless open IOC parsers (Emerging Threats IPs + OpenPhish URLs)
        _, _, ip_iocs = parse_text_ip_list(
            b"# comment\n198.51.100.10\n198.51.100.10\n999.1.1.1\n203.0.113.55 # inline\n",
            source_name="Emerging Threats Compromised IPs",
            source_url="https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
        )
        self.assertEqual([i.value for i in ip_iocs], ["198.51.100.10", "203.0.113.55"])
        self.assertEqual(ip_iocs[0].ttl_days, 7)

        _, _, url_iocs = parse_text_url_list(
            b"# OpenPhish\nhttps://phish.example/login\nnot-a-url\nhttp://steal.example/sso\n",
            source_name="OpenPhish Community Phishing URLs",
            source_url="https://openphish.com/feed.txt",
        )
        self.assertEqual(len(url_iocs), 2)
        self.assertEqual(url_iocs[0].ttl_days, 14)
        self.assertIn("T1566.002", url_iocs[0].mitre_techniques)

        # 2. MalwareBazaar Community API v1 JSON parsing & auth error detection
        _, _, mb_json_iocs = parse_malwarebazaar_json(
            json.dumps(
                {
                    "query_status": "ok",
                    "data": [
                        {
                            "sha256_hash": "c" * 64,
                            "signature": "LummaStealer",
                            "first_seen": "2026-12-20 12:00:00",
                            "tags": ["lumma", "exe"],
                        }
                    ],
                }
            ).encode()
        )
        self.assertEqual(len(mb_json_iocs), 1)
        self.assertEqual(mb_json_iocs[0].malware_family, "LummaStealer")
        self.assertEqual(mb_json_iocs[0].ttl_days, 30)

        with self.assertRaises(ValueError):
            parse_malwarebazaar_json(json.dumps({"query_status": "no_api_key"}).encode())

        # 3. Missing Auth-Key guard & retired legacy export guard
        prev_key = os.environ.pop("ASTIC_ABUSECH_AUTH_KEY", None)
        try:
            res_missing = test_feed("https://threatfox-api.abuse.ch/api/v1/", "threatfox_json")
            self.assertFalse(res_missing.ok)
            self.assertIn("ASTIC_ABUSECH_AUTH_KEY", res_missing.error or "")

            res_legacy = test_feed("https://urlhaus.abuse.ch/downloads/json_recent/", "urlhaus_json")
            self.assertFalse(res_legacy.ok)
            self.assertIn("HTTP 410", res_legacy.error or "")

            # 4. Automatic migration of cached DB legacy abuse.ch URLs in reset_default_sources
            with self.db.connect() as conn:
                conn.execute(
                    "DELETE FROM sources WHERE url = 'https://threatfox-api.abuse.ch/api/v1/'"
                )
                conn.execute(
                    """
                    INSERT INTO sources
                    (name, url, category, feed_type, enabled, trust_weight, poll_interval_minutes, tags_json, created_at)
                    VALUES ('Legacy TF', 'https://threatfox.abuse.ch/export/json/recent/', 'tradecraft', 'threatfox_json', 1, 1.2, 60, '[]', '2026-12-01T00:00:00Z')
                    """
                )
            self.db.reset_default_sources()
            sources = self.db.list_sources()
            urls = {s.url: s for s in sources}
            self.assertNotIn("https://threatfox.abuse.ch/export/json/recent/", urls)
            self.assertIn("https://threatfox-api.abuse.ch/api/v1/", urls)
            self.assertFalse(urls["https://threatfox-api.abuse.ch/api/v1/"].enabled)
            self.assertIn("https://openphish.com/feed.txt", urls)
            self.assertTrue(urls["https://openphish.com/feed.txt"].enabled)
        finally:
            if prev_key is not None:
                os.environ["ASTIC_ABUSECH_AUTH_KEY"] = prev_key

    def test_clustering_prevents_cve_overgrouping_and_preserves_vuln_names(self) -> None:
        from astic.clustering import rebuild_clusters
        from astic.extraction import extract_entities, extract_named_vulnerabilities
        from astic.models import CveEnrichment, SourceCreate

        # 1. Cisco Talos article about Microsoft IIS (NemesIIS) must NOT tag Cisco as vendor
        ent = extract_entities(
            "Cisco Talos analyzes NemesIIS pre-auth RCE in Microsoft IIS (CVE-2026-105519)",
            "Researchers at Cisco Talos Intelligence Group analyzed active exploitation of NemesIIS affecting Microsoft IIS servers.",
            url="https://blog.talosintelligence.com/nemesiis-iis-rce/",
            source_category="adversary_campaign",
        )
        self.assertIn("Microsoft", ent.vendors)
        self.assertNotIn("Cisco", ent.vendors)
        self.assertIn("NemesIIS", extract_named_vulnerabilities(
            "Cisco Talos analyzes NemesIIS pre-auth RCE in Microsoft IIS",
            "Dubbed NemesIIS, the bug impacts Microsoft IIS.",
        ))

        # 2. Seed separate articles for NemesIIS, ASP.NET, Windows HTTP.sys + a multi-CVE roundup + a zero-CVE bridge
        src_talos = self.db.create_source(SourceCreate(name="Talos Test", url="https://talos.test/rss", category="adversary_campaign"))
        src_news = self.db.create_source(SourceCreate(name="News Test", url="https://news.test/rss", category="news"))
        now = "2026-12-21T12:00:00Z"

        def _add(src_id: int, ext: str, title: str, summary: str, url: str, cat: str = "news") -> None:
            e = extract_entities(title, summary, url, source_category=cat)
            self.db.upsert_article(
                {
                    "source_id": src_id,
                    "external_id": ext,
                    "title": title,
                    "url": url,
                    "summary": summary,
                    "published_at": now,
                    "cves": e.cves,
                    "mitre_techniques": e.mitre_techniques,
                    "attack_vectors": e.attack_vectors,
                    "threat_actors": e.threat_actors,
                    "vendors": e.vendors,
                    "exploit_signals": e.exploit_signals,
                }
            )

        # Focused NemesIIS pair (one mentions CVE, one mentions codename NemesIIS)
        _add(
            src_talos.id,
            "a1",
            "NemesIIS: Critical Pre-Auth Remote Code Execution in Microsoft IIS",
            "Cisco Talos observed active exploitation of CVE-2026-105519 in IIS.",
            "https://blog.talosintelligence.com/nemesiis/",
            "adversary_campaign",
        )
        _add(
            src_news.id,
            "a2",
            "Microsoft patches actively exploited CVE-2026-105519 (NemesIIS) zero-day",
            "Threat actors are exploiting NemesIIS against exposed Windows IIS web servers.",
            "https://news.test/nemesiis",
        )
        # Separate ASP.NET vulnerability
        _add(
            src_news.id,
            "a3",
            "ASP.NET Core Authentication Bypass Flaw CVE-2026-142748 Patched",
            "Microsoft fixed CVE-2026-142748 affecting ASP.NET Core web applications.",
            "https://news.test/aspnet",
        )
        # Separate Windows HTTP.sys vulnerability (with official KEV/CNA vuln_name, title missing product details)
        _add(
            src_news.id,
            "a4",
            "Microsoft Security Advisory CVE-2026-145705",
            "Urgent kernel patch issued for CVE-2026-145705.",
            "https://news.test/httpsys",
        )
        # Multi-CVE Patch Tuesday roundup mentioning all 3 CVEs — MUST NOT glue the 3 separate clusters together!
        _add(
            src_talos.id,
            "a5",
            "December Microsoft Patch Tuesday Roundup",
            "Cisco Talos covers CVE-2026-105519, CVE-2026-142748, and CVE-2026-145705 in this month's Microsoft rollup.",
            "https://blog.talosintelligence.com/patch-tuesday/",
            "adversary_campaign",
        )
        # Zero-CVE generic Microsoft article — MUST NOT transitively bridge disjoint CVE clusters
        _add(
            src_news.id,
            "a6",
            "Microsoft IIS and Windows Server Hardening Guidance",
            "Defenders should patch exposed Microsoft IIS and Windows HTTP services immediately.",
            "https://news.test/hardening",
        )

        self.db.upsert_cve(
            CveEnrichment(
                cve_id="CVE-2026-105519",
                cvss_score=9.8,
                epss_score=0.92,
                in_kev=True,
                exploit_maturity="weaponized_kev",
                vuln_name="Microsoft IIS Remote Code Execution Vulnerability",
            )
        )
        self.db.upsert_cve(
            CveEnrichment(
                cve_id="CVE-2026-145705",
                cvss_score=9.1,
                epss_score=0.45,
                in_kev=False,
                exploit_maturity="poc_available",
                vuln_name="Windows HTTP.sys Remote Code Execution Vulnerability",
            )
        )

        rebuild_clusters(self.db)
        clusters = self.db.list_clusters(limit=30)

        # Verify each focused CVE stayed in its own separate cluster (not merged with the other two)
        nemesiis_cluster = next(c for c in clusters if c.cves == ["CVE-2026-105519"])
        aspnet_cluster = next(c for c in clusters if c.cves == ["CVE-2026-142748"])
        httpsys_cluster = next(c for c in clusters if c.cves == ["CVE-2026-145705"])

        self.assertEqual(nemesiis_cluster.article_count, 2)
        self.assertIn("NemesIIS", nemesiis_cluster.title)
        self.assertIn("CVE-2026-105519", nemesiis_cluster.title)
        self.assertIn("NemesIIS", nemesiis_cluster.summary)
        self.assertNotIn("Cisco", nemesiis_cluster.vendors)
        self.assertIn("Microsoft", nemesiis_cluster.vendors)

        self.assertEqual(aspnet_cluster.article_count, 1)
        self.assertIn("ASP.NET", aspnet_cluster.title)

        self.assertEqual(httpsys_cluster.article_count, 1)
        self.assertIn("Windows HTTP.sys", httpsys_cluster.title)

    def test_clustering_screenshot_regressions_fixed(self) -> None:
        from astic.clustering import rebuild_clusters
        from astic.extraction import extract_entities
        from astic.ingestion import parse_cisa_kev_json
        from astic.models import CveEnrichment, SourceCreate

        # 1. CISA KEV parser should never duplicate vendor/product prefixes already present in vulnerabilityName
        kev_payload = json.dumps(
            {
                "title": "CISA KEV",
                "vulnerabilities": [
                    {
                        "cveID": "CVE-2026-142383",
                        "vendorProject": "Fortinet",
                        "product": "FortiWeb",
                        "vulnerabilityName": "Fortinet FortiWeb Path Traversal Vulnerability",
                        "dateAdded": "2026-12-21",
                        "shortDescription": "Fortinet FortiWeb contains a path traversal vulnerability.",
                        "requiredAction": "Apply mitigations.",
                        "dueDate": "2027-01-11",
                        "knownRansomwareCampaignUse": "Unknown",
                    }
                ],
            }
        ).encode("utf-8")
        _, kev_entries, _ = parse_cisa_kev_json(kev_payload)
        self.assertEqual(
            kev_entries[0]["title"],
            "CISA KEV: CVE-2026-142383 — Fortinet FortiWeb Path Traversal Vulnerability",
        )
        self.assertNotIn("Fortinet FortiWeb Fortinet FortiWeb", kev_entries[0]["title"])

        src_kev = self.db.create_source(
            SourceCreate(
                name="CISA KEV",
                url="https://cisa.test/kev",
                feed_type="cisa_kev_json",
                category="cve_kev",
                trust_weight=1.4,
            )
        )
        src_cs = self.db.create_source(
            SourceCreate(
                name="CrowdStrike Blog",
                url="https://cs.test/rss",
                category="adversary_campaign",
                trust_weight=1.25,
            )
        )
        src_news = self.db.create_source(
            SourceCreate(
                name="BleepingComputer",
                url="https://bc.test/rss",
                category="news",
                trust_weight=1.1,
            )
        )

        # Advisory IDs must not be mistaken for vulnerability codenames, while IIS2Bleed/NemesIIS are detected
        from astic.extraction import extract_named_vulnerabilities

        self.assertEqual(
            extract_named_vulnerabilities("FG-IR-26-041: Critical Pre-Auth RCE in FortiOS", ""),
            [],
        )
        self.assertEqual(
            extract_named_vulnerabilities("PAN-SA-2026-0018: Critical SQL Injection in Expedition", ""),
            [],
        )
        self.assertIn(
            "IIS2Bleed",
            extract_named_vulnerabilities("IIS2Bleed (CVE-2026-145705) actively exploited on exposed IIS hosts", ""),
        )

        def _add(source_id: int, ext_id: str, title: str, summary: str, url: str, cat: str = "news") -> None:
            ext = extract_entities(title, summary, url, source_category=cat)
            self.db.upsert_article(
                {
                    "source_id": source_id,
                    "external_id": ext_id,
                    "title": title,
                    "url": url,
                    "summary": summary,
                    "published_at": "2026-12-21T14:00:00Z",
                    "cves": ext.cves,
                    "mitre_techniques": ext.mitre_techniques,
                    "attack_vectors": ext.attack_vectors,
                    "threat_actors": ext.threat_actors,
                    "vendors": ext.vendors,
                    "exploit_signals": ext.exploit_signals,
                }
            )

        # Promotional headline + authoritative KEV for CVE-2026-142748 (NemesIIS)
        _add(
            src_cs.id,
            "cs-promo",
            "How the Falcon Platform Defends Against CVE-2026-142748 (NemesIIS)",
            "CrowdStrike Falcon detects exploitation attempts against CVE-2026-142748 (NemesIIS) on Windows servers.",
            "https://crowdstrike.com/blog/nemesiis",
            "adversary_campaign",
        )
        _add(
            src_kev.id,
            "kev-nemesiis",
            "CISA KEV: CVE-2026-142748 — Microsoft .NET Framework Code Injection Vulnerability",
            "Microsoft .NET Framework contains a code injection vulnerability exploited as NemesIIS.",
            "https://cisa.gov/kev/CVE-2026-142748",
            "kev",
        )
        # Separate CVE-2026-145705 (IIS2Bleed)
        _add(
            src_news.id,
            "bc-iis2bleed",
            "IIS2Bleed (CVE-2026-145705) actively exploited on exposed IIS hosts",
            "Attackers are scanning for CVE-2026-145705 (IIS2Bleed) in Microsoft HTTP.sys.",
            "https://bc.test/iis2bleed",
        )
        # Dual-CVE combined post mentioning BOTH NemesIIS and IIS2Bleed — must NOT merge them!
        _add(
            src_news.id,
            "bc-dual",
            "Comparing NemesIIS (CVE-2026-142748) and IIS2Bleed (CVE-2026-145705) Exploitation Waves",
            "Defenders face dual IIS threats from CVE-2026-142748 and CVE-2026-145705.",
            "https://bc.test/dual-iis",
        )
        # Zero-CVE Microsoft / C2 tradecraft post — must NOT get vacuumed into NemesIIS via vendor_vector_match!
        _add(
            src_cs.id,
            "cs-c2",
            "New Cobalt Strike C2 Beacon Loader Targets Microsoft Active Directory",
            "Malware tradecraft analysis of a new C2 implant abusing Microsoft Windows services.",
            "https://crowdstrike.com/blog/c2-loader",
            "adversary_campaign",
        )
        # Multi-CVE CISA KEV roundup — must keep its roundup headline (NOT overwritten by ADOdb!)
        _add(
            src_news.id,
            "bc-kev-roundup",
            "CISA Adds 22 New Vulnerabilities to Its Known Exploited Vulnerabilities Catalog",
            "CISA added CVE-2025-46337, CVE-2026-123903, and CVE-2026-142119 to the KEV catalog today.",
            "https://bc.test/cisa-adds-22",
        )
        # Legacy cached KEV row with duplicated vendor/product prefix
        _add(
            src_kev.id,
            "kev-legacy-dup",
            "CISA KEV: CVE-2026-123903 — Broadcom VMware vCenter Server Broadcom VMware vCenter Server Improper Authentication Vulnerability",
            "Broadcom VMware vCenter Server Broadcom VMware vCenter Server contains an improper authentication vulnerability.",
            "https://cisa.gov/kev/CVE-2026-123903",
            "kev",
        )

        self.db.upsert_cve(
            CveEnrichment(
                cve_id="CVE-2026-142748",
                cvss_score=9.8,
                epss_score=0.91,
                in_kev=True,
                exploit_maturity="weaponized_kev",
                vuln_name="Microsoft .NET Framework Code Injection Vulnerability",
            )
        )
        self.db.upsert_cve(
            CveEnrichment(
                cve_id="CVE-2025-46337",
                cvss_score=9.8,
                epss_score=0.80,
                in_kev=True,
                exploit_maturity="weaponized_kev",
                vuln_name="ADOdb SQL Injection Vulnerability",
            )
        )
        self.db.upsert_cve(
            CveEnrichment(
                cve_id="CVE-2026-123903",
                cvss_score=9.1,
                epss_score=0.62,
                in_kev=True,
                exploit_maturity="weaponized_kev",
                vuln_name="Broadcom VMware vCenter Server Improper Authentication Vulnerability",
            )
        )

        rebuild_clusters(self.db)
        clusters = self.db.list_clusters(limit=30)

        # NemesIIS stays strictly CVE-2026-142748 (2 items: KEV + CS promo), non-promotional authoritative title
        nemesiis = next(c for c in clusters if c.cves == ["CVE-2026-142748"])
        self.assertEqual(nemesiis.article_count, 2)
        self.assertEqual(
            nemesiis.title,
            "NemesIIS (CVE-2026-142748) — Microsoft .NET Framework Code Injection Vulnerability",
        )
        self.assertNotIn("How the Falcon Platform", nemesiis.title)

        # IIS2Bleed stays in its own cluster
        iis2bleed = next(c for c in clusters if c.cves == ["CVE-2026-145705"])
        self.assertEqual(iis2bleed.article_count, 1)
        self.assertIn("IIS2Bleed", iis2bleed.title)

        # Zero-CVE C2 post stays out of NemesIIS
        c2_cluster = next(c for c in clusters if "Cobalt Strike" in c.title)
        self.assertEqual(c2_cluster.cves, [])

        # Non-CISA multi-CVE roundup keeps its own roundup headline untouched
        dual_roundup = next(c for c in clusters if "Comparing NemesIIS" in c.title)
        self.assertEqual(len(dual_roundup.cves), 2)

        # CISA KEV batch announcement ('CISA Adds 22...') fans out into matching single-CVE cluster (vCenter)
        # instead of creating a noisy standalone 22-CVE cluster or replacing titles with ADOdb
        self.assertFalse(any("CISA Adds 22 New Vulnerabilities" in c.title for c in clusters))
        self.assertFalse(any("ADOdb" in c.title for c in clusters))

        # Legacy duplicated KEV title/summary gets cleaned cleanly AND carries the attached CISA batch bulletin
        vcenter = next(c for c in clusters if c.cves == ["CVE-2026-123903"])
        self.assertEqual(
            vcenter.title,
            "CVE-2026-123903 — Broadcom VMware vCenter Server Improper Authentication Vulnerability",
        )
        self.assertEqual(vcenter.article_count, 2)
        self.assertTrue(any("CISA Adds 22 New Vulnerabilities" in a.title for a in vcenter.articles))
        self.assertNotIn("Broadcom VMware vCenter Server Broadcom VMware", vcenter.title)
        self.assertNotIn("Broadcom VMware vCenter Server Broadcom VMware", vcenter.summary)

    def test_stale_cve_cutoff_prevents_old_vulns_grouping_with_new_data(self) -> None:
        from astic.clustering import rebuild_clusters
        from astic.extraction import extract_entities, filter_stale_cves
        from astic.models import CveEnrichment, SourceCreate

        # 1. Direct helper checks: new 2026 Zyxel vuln citing 2022-2024 history drops stale CVEs
        filtered = filter_stale_cves(
            ["CVE-2022-0342", "CVE-2023-28771", "CVE-2024-40891", "CVE-2026-86934"],
            title="Zyxel Multiple Firewalls Critical Authentication Bypass (CVE-2026-86934)",
            reference_year=2026,
            max_year_gap=1,
            max_age_years=2,
        )
        self.assertEqual(filtered, ["CVE-2026-86934"])

        # Multi-CVE roundup with no CVE in title spanning 2022..2026 keeps only recent era (newest-first)
        roundup_filtered = filter_stale_cves(
            ["CVE-2022-0342", "CVE-2023-28771", "CVE-2024-40891", "CVE-2025-1732", "CVE-2026-86934"],
            title="Zyxel Firewall Vulnerability Roundup",
            reference_year=2026,
            max_year_gap=1,
            max_age_years=2,
        )
        self.assertEqual(roundup_filtered, ["CVE-2026-86934", "CVE-2025-1732"])

        # Standalone single-CVE alert solely about an older KEV keeps its own CVE intact
        self.assertEqual(
            filter_stale_cves(["CVE-2022-0342"], title="CISA KEV: CVE-2022-0342 — Zyxel Multiple Firewalls", reference_year=2026),
            ["CVE-2022-0342"],
        )

        # 2. End-to-end clustering test (including legacy cached DB row containing un-filtered old CVEs)
        src_kev = self.db.create_source(
            SourceCreate(name="CISA KEV", url="https://cisa.test/kev", feed_type="cisa_kev_json", category="cve_kev", trust_weight=1.5)
        )
        src_news = self.db.create_source(
            SourceCreate(name="BleepingComputer", url="https://bc.test/rss", category="news", trust_weight=1.1)
        )

        # Standalone newly-added CISA KEV alert for 4-year-old CVE-2022-0342
        e_old = extract_entities(
            "CISA KEV: CVE-2022-0342 — Zyxel Multiple Firewalls Improper Authentication Vulnerability",
            "Zyxel USG/ZyWALL, USG FLEX, ATP, VPN, and NSG series firewalls contain an improper authentication vulnerability.",
            "https://cisa.gov/kev/CVE-2022-0342",
            source_category="cve_kev",
            reference_year=2026,
        )
        self.db.upsert_article(
            {
                "source_id": src_kev.id,
                "external_id": "kev-zyxel-2022",
                "title": "CISA KEV: CVE-2022-0342 — Zyxel Multiple Firewalls Improper Authentication Vulnerability",
                "url": "https://cisa.gov/kev/CVE-2022-0342",
                "summary": "Zyxel USG/ZyWALL, USG FLEX, ATP, VPN, and NSG series firewalls contain an improper authentication vulnerability.",
                "published_at": "2026-12-15T12:00:00Z",
                "cves": e_old.cves,
                "mitre_techniques": e_old.mitre_techniques,
                "attack_vectors": e_old.attack_vectors,
                "threat_actors": e_old.threat_actors,
                "vendors": e_old.vendors,
                "exploit_signals": e_old.exploit_signals,
            }
        )

        # New 2026 Zyxel firewall advisory
        e_new = extract_entities(
            "Zyxel patches critical authentication bypass CVE-2026-86934 in multiple firewalls",
            "Zyxel released firmware updates for CVE-2026-86934. Earlier attacks targeted CVE-2022-0342, CVE-2023-28771, and CVE-2024-40891.",
            "https://bc.test/zyxel-2026",
            source_category="news",
            reference_year=2026,
        )
        self.assertEqual(e_new.cves, ["CVE-2026-86934"])
        self.db.upsert_article(
            {
                "source_id": src_news.id,
                "external_id": "news-zyxel-2026",
                "title": "Zyxel patches critical authentication bypass CVE-2026-86934 in multiple firewalls",
                "url": "https://bc.test/zyxel-2026",
                "summary": "Zyxel released firmware updates for CVE-2026-86934. Earlier attacks targeted CVE-2022-0342, CVE-2023-28771, and CVE-2024-40891.",
                "published_at": "2026-12-16T12:00:00Z",
                # Simulate a legacy cached DB article that still had all 4 CVEs stored before this fix!
                "cves": ["CVE-2022-0342", "CVE-2023-28771", "CVE-2024-40891", "CVE-2026-86934"],
                "mitre_techniques": e_new.mitre_techniques,
                "attack_vectors": e_new.attack_vectors,
                "threat_actors": e_new.threat_actors,
                "vendors": e_new.vendors,
                "exploit_signals": e_new.exploit_signals,
            }
        )

        # Fresh 0-CVE Zyxel article with high lexical overlap to the 2022 KEV — must NOT merge into 2022 CVE!
        e_zero = extract_entities(
            "Zyxel Multiple Firewalls Improper Authentication Vulnerability Under Attack",
            "Zyxel USG/ZyWALL, USG FLEX, ATP, VPN, and NSG series firewalls improper authentication exploitation detected.",
            "https://bc.test/zyxel-zero-cve",
            source_category="news",
            reference_year=2026,
        )
        self.db.upsert_article(
            {
                "source_id": src_news.id,
                "external_id": "news-zyxel-zero-cve",
                "title": "Zyxel Multiple Firewalls Improper Authentication Vulnerability Under Attack",
                "url": "https://bc.test/zyxel-zero-cve",
                "summary": "Zyxel USG/ZyWALL, USG FLEX, ATP, VPN, and NSG series firewalls improper authentication exploitation detected.",
                "published_at": "2026-12-16T13:00:00Z",
                "cves": [],
                "mitre_techniques": e_zero.mitre_techniques,
                "attack_vectors": e_zero.attack_vectors,
                "threat_actors": e_zero.threat_actors,
                "vendors": e_zero.vendors,
                "exploit_signals": e_zero.exploit_signals,
            }
        )

        self.db.upsert_cve(
            CveEnrichment(
                cve_id="CVE-2022-0342",
                cvss_score=9.8,
                epss_score=0.99,
                in_kev=True,
                exploit_maturity="weaponized_kev",
                vuln_name="Zyxel Multiple Firewalls Improper Authentication Vulnerability",
            )
        )
        self.db.upsert_cve(
            CveEnrichment(
                cve_id="CVE-2026-86934",
                cvss_score=8.8,
                epss_score=0.25,
                in_kev=False,
                exploit_maturity="poc_available",
                vuln_name="Zyxel Firewall Authentication Bypass Vulnerability",
            )
        )

        rebuild_clusters(self.db)
        clusters = self.db.list_clusters(limit=20)

        # 2026 cluster has ONLY CVE-2026-86934 (no stale 2022-2024 CVEs, does not inherit 2022 KEV status!)
        zyxel_2026 = next(c for c in clusters if "CVE-2026-86934" in c.cves)
        self.assertEqual(zyxel_2026.cves, ["CVE-2026-86934"])
        self.assertFalse(zyxel_2026.has_kev)
        self.assertEqual(zyxel_2026.max_cvss, 8.8)

        # 2022 KEV cluster stays strictly isolated (does NOT absorb the fresh 0-CVE article or 2026 CVE)
        zyxel_2022 = next(c for c in clusters if "CVE-2022-0342" in c.cves)
        self.assertEqual(zyxel_2022.cves, ["CVE-2022-0342"])
        self.assertEqual(zyxel_2022.article_count, 1)

    def test_article_dedup_cisa_kev_fanout_and_kev_catalog(self) -> None:
        from astic.clustering import rebuild_clusters
        from astic.extraction import extract_entities
        from astic.models import CveEnrichment, SourceCreate
        from astic.static_site import export_static_site

        src_cs = self.db.create_source(
            SourceCreate(name="CrowdStrike Blog", url="https://cs.test/rss", category="adversary_campaign", trust_weight=1.4)
        )
        src_kev = self.db.create_source(
            SourceCreate(name="CISA KEV", url="https://cisa.test/kev", feed_type="cisa_kev_json", category="cve_kev", trust_weight=1.6)
        )
        src_cisa_rss = self.db.create_source(
            SourceCreate(name="CISA Advisories", url="https://cisa.test/all.xml", category="gov_bulletin", trust_weight=1.5)
        )

        # 1. Rotating GUIDs + tracking params from the same source must deduplicate cleanly in upsert_article
        e_cs = extract_entities(
            "How the Falcon Platform Defends Against CVE-2026-142748 (NemesIIS)",
            "CrowdStrike Falcon detects exploitation of CVE-2026-142748.",
            "https://crowdstrike.com/blog/nemesiis?utm_source=rss",
            source_category="adversary_campaign",
        )
        id1, is_new1 = self.db.upsert_article(
            {
                "source_id": src_cs.id,
                "external_id": "guid-run-1",
                "title": "How the Falcon Platform Defends Against CVE-2026-142748 (NemesIIS)",
                "url": "https://crowdstrike.com/blog/nemesiis?utm_source=rss",
                "summary": "CrowdStrike Falcon detects exploitation of CVE-2026-142748.",
                "published_at": "2026-12-14T12:00:00Z",
                "cves": e_cs.cves,
                "mitre_techniques": e_cs.mitre_techniques,
                "attack_vectors": e_cs.attack_vectors,
                "threat_actors": e_cs.threat_actors,
                "vendors": e_cs.vendors,
                "exploit_signals": e_cs.exploit_signals,
            }
        )
        id2, is_new2 = self.db.upsert_article(
            {
                "source_id": src_cs.id,
                "external_id": "guid-run-2-rotated",
                "title": "How the Falcon Platform Defends Against CVE-2026-142748 (NemesIIS)",
                "url": "https://crowdstrike.com/blog/nemesiis?utm_campaign=feed2",
                "summary": "",
                "published_at": "2026-12-14T18:00:00Z",
                "cves": e_cs.cves,
                "mitre_techniques": e_cs.mitre_techniques,
                "attack_vectors": e_cs.attack_vectors,
                "threat_actors": e_cs.threat_actors,
                "vendors": e_cs.vendors,
                "exploit_signals": e_cs.exploit_signals,
            }
        )
        self.assertTrue(is_new1)
        self.assertFalse(is_new2)
        self.assertEqual(id1, id2)

        # Simulate pre-existing legacy duplicate rows already cached in SQLite (bypassing upsert_article)
        with self.db.connect() as conn:
            conn.execute(
                """
                INSERT INTO articles
                (source_id, external_id, title, url, summary, published_at, fetched_at, cves_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    src_cs.id,
                    "legacy-dup-row",
                    "How the Falcon Platform Defends Against CVE-2026-142748 (NemesIIS)",
                    "https://crowdstrike.com/blog/nemesiis?ref=old",
                    "",
                    "2026-12-14T12:00:00Z",
                    "2026-12-14T12:00:00Z",
                    json.dumps(["CVE-2026-142748"]),
                ),
            )

        # 2. Two distinct individual KEV entries + one multi-CVE CISA KEV batch announcement referencing BOTH
        for cid, title, pub in (
            ("CVE-2026-142748", "CISA KEV: CVE-2026-142748 — Microsoft .NET Framework Code Injection Vulnerability", "2026-12-15T10:00:00Z"),
            ("CVE-2022-0342", "CISA KEV: CVE-2022-0342 — Zyxel Multiple Firewalls Improper Authentication Vulnerability", "2026-12-15T10:00:00Z"),
        ):
            ent = extract_entities(title, title, f"https://cisa.gov/kev?q={cid}", source_category="cve_kev")
            self.db.upsert_article(
                {
                    "source_id": src_kev.id,
                    "external_id": f"cisa-kev:{cid}",
                    "title": title,
                    "url": f"https://cisa.gov/kev?q={cid}",
                    "summary": title,
                    "published_at": pub,
                    "cves": ent.cves,
                    "mitre_techniques": ent.mitre_techniques,
                    "attack_vectors": ent.attack_vectors,
                    "threat_actors": ent.threat_actors,
                    "vendors": ent.vendors,
                    "exploit_signals": ent.exploit_signals,
                }
            )
            self.db.upsert_cve(
                CveEnrichment(
                    cve_id=cid,
                    cvss_score=9.8,
                    epss_score=0.95,
                    in_kev=True,
                    kev_date_added="2026-12-15",
                    kev_due_date="2027-01-05",
                    kev_ransomware_use="Known" if cid == "CVE-2026-142748" else "Unknown",
                    exploit_maturity="weaponized_kev",
                    vuln_name=title.split("— ", 1)[1],
                )
            )

        # Multi-CVE CISA KEV batch announcement mentioning BOTH CVEs
        self.db.upsert_article(
            {
                "source_id": src_cisa_rss.id,
                "external_id": "cisa-batch-2",
                "title": "CISA Adds Two Known Exploited Vulnerabilities to Catalog",
                "url": "https://www.cisa.gov/news-events/alerts/2026/12/15/cisa-adds-two-kev",
                "summary": "CISA added CVE-2026-142748 and CVE-2022-0342 to the KEV catalog today.",
                "published_at": "2026-12-15T14:00:00Z",
                "cves": ["CVE-2026-142748", "CVE-2022-0342"],
                "mitre_techniques": [],
                "attack_vectors": ["Vulnerability Advisory"],
                "threat_actors": [],
                "vendors": ["Microsoft", "Zyxel"],
                "exploit_signals": ["active_exploitation"],
            }
        )

        rebuild_clusters(self.db)
        clusters = self.db.list_clusters(limit=20)

        # Exactly 2 focused clusters (batch announcement did NOT merge them and did NOT stay as a noisy 3rd cluster!)
        self.assertEqual(len(clusters), 2)

        nemesiis = next(c for c in clusters if c.cves == ["CVE-2026-142748"])
        zyxel = next(c for c in clusters if c.cves == ["CVE-2022-0342"])

        # Legacy duplicate CrowdStrike row was collapsed -> exactly 3 unique articles (KEV + 1 CrowdStrike + CISA batch)
        self.assertEqual(nemesiis.article_count, 3)
        self.assertEqual(len([a for a in nemesiis.articles if "CrowdStrike" in a.source_name]), 1)
        self.assertTrue(any("CISA Adds Two Known Exploited" in a.title for a in nemesiis.articles))

        # Zyxel cluster ALSO received the same CISA batch bulletin non-transitively, with ZERO CVE leakage!
        self.assertEqual(zyxel.article_count, 2)
        self.assertEqual(zyxel.cves, ["CVE-2022-0342"])
        self.assertTrue(any("CISA Adds Two Known Exploited" in a.title for a in zyxel.articles))

        # 3. KEV catalog helper & static export kev.json
        kev_payload = self.db.get_kev_catalog(sort="recent", limit=50)
        self.assertEqual(kev_payload["total_kev"], 2)
        self.assertEqual(len(kev_payload["bulletins"]), 1)
        self.assertEqual(kev_payload["bulletins"][0]["cves"], ["CVE-2026-142748", "CVE-2022-0342"])
        by_cid = {c["cve_id"]: c for c in kev_payload["cves"]}
        self.assertEqual(by_cid["CVE-2026-142748"]["cluster_id"], nemesiis.id)
        self.assertEqual(by_cid["CVE-2022-0342"]["cluster_id"], zyxel.id)

        with tempfile.TemporaryDirectory() as td:
            out_dir = Path(td) / "static_kev_test"
            export_static_site(self.db, out_dir, fallback_demo=False)
            exported_kev = json.loads((out_dir / "api-data" / "kev.json").read_text(encoding="utf-8"))
            self.assertEqual(exported_kev["total_kev"], 2)
            self.assertEqual(len(exported_kev["bulletins"]), 1)

    def test_jfrog_html_feed_mitre_attack_and_etda_enrichment(self) -> None:
        from astic.clustering import rebuild_clusters
        from astic.extraction import extract_entities
        from astic.ingestion import parse_xml_feed
        from astic.models import SourceCreate
        from astic.threat_actors import parse_misp_galaxy_actors

        # 1. Verify JFrog + newly curated supply-chain/CTI feeds are in default sources
        source_names = {s.name for s in self.db.list_sources()}
        for expected in (
            "JFrog Security Research",
            "Datadog Security Labs",
            "Snyk Security Research Blog",
            "Sonatype Supply Chain Security",
            "Check Point Research",
        ):
            self.assertIn(expected, source_names)

        # 2. Verify HTML research-index fallback parser extracts JFrog research posts cleanly
        jfrog_html = b"""<!doctype html>
        <html><head><title>JFrog Security Real Time Posts</title></head><body>
          <article>
            <a href="/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/">
              <h2>LeaderboardCoup - Massive skills.sh campaign delivers Windows infostealer</h2>
            </a>
            <p>Malicious agent skills on skills.sh use runInThisContext and EtherHiding smart contracts to deploy a browser credential infostealer.</p>
            <span>21 Dec, 2026</span>
          </article>
        </body></html>"""
        feed_title, entries = parse_xml_feed(jfrog_html, base_url="https://research.jfrog.com/post/")
        self.assertEqual(feed_title, "JFrog Security Real Time Posts")
        self.assertEqual(len(entries), 1)
        self.assertEqual(
            entries[0]["url"],
            "https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/",
        )
        self.assertEqual(entries[0]["published_at"], "2026-12-21T00:00:00Z")

        # 3. Verify ETDA / MISP Galaxy threat actor JSON parser
        galaxy_json = json.dumps(
            {
                "values": [
                    {
                        "value": "TestGroupX",
                        "description": "Custom APT group parsed from ETDA MISP galaxy JSON.",
                        "meta": {
                            "synonyms": ["ShadowAlias99", "UNC9999"],
                            "country": "CN",
                            "cfr-type-of-incident": ["Espionage"],
                            "cfr-target-category": ["Telecommunications", "Government"],
                            "tools": ["CustomBackdoor"],
                            "refs": ["https://apt.etda.or.th/cgi-bin/showcard.cgi?g=TestGroupX"],
                        },
                    }
                ]
            }
        ).encode("utf-8")
        parsed_actors = parse_misp_galaxy_actors(galaxy_json)
        self.assertEqual(len(parsed_actors), 1)
        self.assertEqual(parsed_actors[0]["country"], "China")
        self.assertIn("UNC9999", parsed_actors[0]["aliases"])
        self.db.upsert_threat_actors(parsed_actors)

        # 4. Verify behavioral MITRE ATT&CK inference + ETDA alias resolution + actor_profiles hydration on clusters
        src_jfrog = self.db.create_source(
            SourceCreate(name="JFrog Test", url="https://research.jfrog.test/post/", category="supply_chain")
        )
        ent_sc = extract_entities(
            entries[0]["title"],
            entries[0]["summary"],
            entries[0]["url"],
            source_category="supply_chain",
        )
        # No explicit T1xxx IDs in text -> behavioral inference should still map Supply Chain + Infostealer + Web Service
        self.assertIn("T1195.002", ent_sc.mitre_techniques)
        self.assertIn("T1555.003", ent_sc.mitre_techniques)
        self.db.upsert_article(
            {
                "source_id": src_jfrog.id,
                "external_id": "jfrog-1",
                "title": entries[0]["title"],
                "url": entries[0]["url"],
                "summary": entries[0]["summary"],
                "published_at": "2026-12-21T10:00:00Z",
                "cves": ent_sc.cves,
                "mitre_techniques": ent_sc.mitre_techniques,
                "attack_vectors": ent_sc.attack_vectors,
                "threat_actors": ent_sc.threat_actors,
                "vendors": ent_sc.vendors,
                "exploit_signals": ent_sc.exploit_signals,
            }
        )

        # Article referencing ETDA alias 'UNC9999' AND curated ETDA alias 'Earth Estries' (Salt Typhoon) with NO explicit T1xxx
        self.db.upsert_article(
            {
                "source_id": src_jfrog.id,
                "external_id": "actor-alias-1",
                "title": "Earth Estries and UNC9999 Target Telecom Edge Routers",
                "url": "https://research.jfrog.test/post/telecom-campaign",
                "summary": "Researchers observed Earth Estries deploying webshells on exposed edge appliances.",
                "published_at": "2026-12-21T11:00:00Z",
                "cves": [],
                "mitre_techniques": [],
                "attack_vectors": ["Edge / VPN Appliance Exploit"],
                "threat_actors": [],
                "vendors": [],
                "exploit_signals": [],
            }
        )

        rebuild_clusters(self.db)
        clusters = self.db.list_clusters(limit=20)

        lc = next(c for c in clusters if "LeaderboardCoup" in c.title)
        self.assertIn("T1195.002", lc.mitre_techniques)
        mitre_by_id = {m.id: m for m in lc.mitre_details}
        self.assertIn("T1195.002", mitre_by_id)
        self.assertEqual(mitre_by_id["T1195.002"].name, "Compromise Software Supply Chain")
        self.assertEqual(mitre_by_id["T1195.002"].url, "https://attack.mitre.org/techniques/T1195/002/")

        telecom = next(c for c in clusters if "Earth Estries" in c.title)
        self.assertIn("Salt Typhoon", telecom.threat_actors)
        self.assertIn("TestGroupX", telecom.threat_actors)
        profile_by_name = {p.name: p for p in telecom.actor_profiles}
        self.assertIn("Salt Typhoon", profile_by_name)
        self.assertIn("apt.etda.or.th", profile_by_name["Salt Typhoon"].etda_url)
        self.assertEqual(profile_by_name["Salt Typhoon"].country, "China")
        self.assertIn("T1505.003", telecom.mitre_techniques)


if __name__ == "__main__":
    unittest.main()

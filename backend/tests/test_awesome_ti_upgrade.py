from __future__ import annotations

import json
import socket
import tempfile
import threading
import time
import unittest
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest.mock import MagicMock

import urllib3
import uvicorn

from astic.allowlist import BenignAllowlist
from astic.api import create_app
from astic.briefing import generate_briefing
from astic.clustering import rebuild_clusters
from astic.database import Database
from astic.enrichment import enrich_iocs
from astic.feed_quality import compute_source_quality_from_stats
from astic.integrations import (
    list_public_integrations_metadata,
    save_integration_key,
)
from astic.intel_feeds import (
    parse_dshield_blocklist,
    parse_feodo_json,
    parse_honeylabs_json,
    parse_ipsum_text,
    parse_spamhaus_drop_json,
    parse_sslbl_csv,
    parse_text_domain_list,
)
from astic.ioc_extractor import extract_iocs_from_text, refang
from astic.malware_families import match_malware_families, parse_malpedia_galaxy_json
from astic.models import BriefingRequest, IOCCreate, SourceCreate
from astic.stix_taxii import discover_taxii2_collections, fetch_taxii2_feed


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class _FakeHttpResp:
    def __init__(self, status: int, data: bytes) -> None:
        self.status = status
        self.data = data


class _MockTaxiiHandler(BaseHTTPRequestHandler):
    expected_auth = "Bearer taxii-secret-token-42"

    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    def _check_auth(self) -> bool:
        got = self.headers.get("Authorization", "")
        if got != self.expected_auth:
            self.send_response(401)
            self.end_headers()
            return False
        return True

    def _send_json(self, payload: dict) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/taxii+json;version=2.1")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:  # noqa: N802
        if not self._check_auth():
            return
        if self.path.rstrip("/") == "/taxii2":
            self._send_json(
                {
                    "title": "ASTIC Test TAXII",
                    "api_roots": [f"http://127.0.0.1:{self.server.server_port}/taxii2/root/"],
                }
            )
            return
        if self.path.rstrip("/") == "/taxii2/root/collections":
            self._send_json(
                {
                    "collections": [
                        {
                            "id": "col-active-c2",
                            "title": "Active C2 Indicators",
                            "can_read": True,
                            "can_write": False,
                        }
                    ]
                }
            )
            return
        if self.path.startswith("/taxii2/root/collections/col-active-c2/objects"):
            self._send_json(
                {
                    "more": False,
                    "objects": [
                        {
                            "type": "malware",
                            "spec_version": "2.1",
                            "id": "malware--11111111-1111-4111-8111-111111111111",
                            "name": "Lumma Stealer",
                        },
                        {
                            "type": "indicator",
                            "spec_version": "2.1",
                            "id": "indicator--22222222-2222-4222-8222-222222222222",
                            "pattern": "[ipv4-addr:value = '185.220.101.47']",
                            "pattern_type": "stix",
                            "confidence": 90,
                            "labels": ["c2"],
                        },
                        {
                            "type": "indicator",
                            "spec_version": "2.1",
                            "id": "indicator--33333333-3333-4333-8333-333333333333",
                            "pattern": "[domain-name:value = 'google.com']",
                            "pattern_type": "stix",
                            "confidence": 60,
                        },
                        {
                            "type": "relationship",
                            "spec_version": "2.1",
                            "id": "relationship--44444444-4444-4444-8444-444444444444",
                            "relationship_type": "indicates",
                            "source_ref": "indicator--22222222-2222-4222-8222-222222222222",
                            "target_ref": "malware--11111111-1111-4111-8111-111111111111",
                        },
                    ],
                }
            )
            return
        self.send_response(404)
        self.end_headers()


class TestAwesomeTiUpgrade(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "test_astic.db"
        self.db = Database(self.db_path)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _start_api(self) -> tuple[uvicorn.Server, threading.Thread, str]:
        port = _free_port()
        app = create_app(db_path=self.db_path, auth_enabled=False, enable_scheduler=False)
        cfg = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error")
        server = uvicorn.Server(cfg)
        thread = threading.Thread(target=server.run, daemon=True)
        thread.start()
        deadline = time.time() + 10.0
        http = urllib3.PoolManager()
        base = f"http://127.0.0.1:{port}"
        while time.time() < deadline:
            try:
                r = http.request("GET", f"{base}/api/health", timeout=0.5)
                if r.status == 200:
                    break
            except Exception:
                time.sleep(0.05)
        return server, thread, base

    def test_benign_allowlist_and_shared_host_preservation(self) -> None:
        al = BenignAllowlist(tranco_domains={"example-tranco.org"})

        # Private / TEST-NET / public DNS IPs dropped
        self.assertTrue(al.should_drop_ioc("ip", "10.0.0.5")[0])
        self.assertTrue(al.should_drop_ioc("ip", "198.51.100.1")[0])
        self.assertTrue(al.should_drop_ioc("ip", "8.8.8.8")[0])
        self.assertFalse(al.should_drop_ioc("ip", "45.155.205.233")[0])

        # Tranco / curated domains and filename lookalikes dropped
        self.assertTrue(al.should_drop_ioc("domain", "github.com")[0])
        self.assertTrue(al.should_drop_ioc("domain", "google.com")[0])
        self.assertTrue(al.should_drop_ioc("domain", "sub.example-tranco.org")[0])
        self.assertTrue(al.should_drop_ioc("domain", "svchost.exe")[0])
        self.assertTrue(al.should_drop_ioc("domain", "readme.md")[0])
        self.assertFalse(al.should_drop_ioc("domain", "evil-c2-panel.xyz")[0])

        # Security vendor blog URLs dropped
        self.assertTrue(al.should_drop_ioc("url", "https://blog.talosintelligence.com/post/")[0])
        # Explicit payload URLs on abused shared hosts preserved
        self.assertFalse(
            al.should_drop_ioc("url", "https://raw.githubusercontent.com/attacker/dropper/main/p.ps1")[0]
        )
        self.assertFalse(
            al.should_drop_ioc("url", "https://discord.com/api/webhooks/12345/abcdef")[0]
        )

    def test_blog_defanged_ioc_extractor_and_cluster_linking(self) -> None:
        self.assertEqual(refang("hxxps://bad[.]example[.]xyz/payload"), "https://bad.example.xyz/payload")

        al = BenignAllowlist()
        sha256 = "a" * 64
        ja3 = "0123456789abcdef0123456789abcdef"
        text = f"""
        During our investigation we saw traffic referencing google.com and 185.10.20.30 in prose,
        plus an explicitly defanged beacon hxxp://drop[.]evil-loader[.]xyz/stage.bin and hash {sha256}.

        Indicators of Compromise
        evil-c2-node.top
        45.155.205.233
        https://raw.githubusercontent.com/attacker/dropper/main/p.ps1
        JA3: {ja3}
        198.51.100.1
        github.com
        """
        iocs, dropped_cnt = extract_iocs_from_text(
            text,
            source_name="Unit 42",
            reference_url="https://unit42.paloaltonetworks.com/test/",
            allowlist=al,
            malware_family="Lumma Stealer",
            threat_actor="Salt Typhoon",
        )
        self.assertGreaterEqual(dropped_cnt, 1)
        by_val = {(i.ioc_type, i.value): i for i in iocs}

        # Strict non-section gating: bare prose IP/domain dropped, defanged URL + SHA256 promoted
        self.assertNotIn(("ip", "185.10.20.30"), by_val)
        self.assertNotIn(("domain", "google.com"), by_val)
        self.assertIn(("url", "http://drop.evil-loader.xyz/stage.bin"), by_val)
        self.assertIn(("sha256", sha256), by_val)

        # IOC section entries promoted (and allowlisted ones dropped)
        self.assertIn(("domain", "evil-c2-node.top"), by_val)
        self.assertIn(("ip", "45.155.205.233"), by_val)
        self.assertIn(("url", "https://raw.githubusercontent.com/attacker/dropper/main/p.ps1"), by_val)
        self.assertIn(("ja3", ja3), by_val)
        self.assertNotIn(("ip", "198.51.100.1"), by_val)
        self.assertNotIn(("domain", "github.com"), by_val)

        # Cluster linking wires blog IOC to cluster
        src = self.db.create_source(
            SourceCreate(
                name="Unit 42 Test",
                url="https://unit42-test.example/feed/",
                category="adversary_campaign",
                feed_type="rss",
            )
        )
        now_iso = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
        self.db.upsert_article(
            {
                "source_id": src.id,
                "external_id": "art-lumma-1",
                "title": "Lumma Stealer Campaign CVE-2026-99001",
                "url": "https://unit42.paloaltonetworks.com/test/",
                "summary": "Lumma Stealer deployed via ClickFix.",
                "published_at": now_iso,
                "cves": ["CVE-2026-99001"],
                "vendors": ["Microsoft"],
                "threat_actors": ["Salt Typhoon"],
                "attack_vectors": ["C2 & Malware Tradecraft"],
                "mitre_techniques": ["T1059"],
                "malware_families": ["Lumma Stealer"],
                "exploit_signals": [],
            }
        )
        rebuild_clusters(self.db)
        self.db.upsert_ioc(by_val[("ip", "45.155.205.233")])
        linked = self.db.link_iocs_to_clusters()
        self.assertGreaterEqual(linked, 1)
        cl = self.db.list_clusters(limit=5)[0]
        cl_iocs = self.db.list_active_iocs_for_cluster(cl)
        self.assertTrue(any(i.value == "45.155.205.233" for i in cl_iocs))

    def test_new_keyless_feed_parsers(self) -> None:
        al = BenignAllowlist()

        # IPsum strict >= 3 gate
        stats: dict[str, int] = {}
        _, _, ipsum = parse_ipsum_text(
            b"# comment\n45.155.205.10\t5\n45.155.205.11\t2\n8.8.8.8\t9\n",
            min_lists=3,
            allowlist=al,
            stats_out=stats,
        )
        self.assertEqual([i.value for i in ipsum], ["45.155.205.10"])
        self.assertGreaterEqual(stats["dropped"], 2)

        # HoneyLabs exploiters + malware infrastructure
        _, _, hl_exp = parse_honeylabs_json(
            json.dumps(
                [
                    {
                        "ip": "91.92.240.15",
                        "events": 42,
                        "asn": "AS12345",
                        "country": "DE",
                        "attack_techniques": ["T1190"],
                    },
                    {"ip": "10.0.0.1", "events": 5},
                ]
            ).encode(),
            allowlist=al,
        )
        self.assertEqual([i.value for i in hl_exp], ["91.92.240.15"])
        self.assertIn("T1190", hl_exp[0].mitre_techniques)

        _, _, hl_url = parse_honeylabs_json(
            json.dumps(
                [
                    {
                        "url": "http://185.220.101.88/mozi.m",
                        "sightings": 12,
                        "malware_family": "Mozi",
                    }
                ]
            ).encode(),
            allowlist=al,
        )
        self.assertEqual(len(hl_url), 1)
        self.assertEqual(hl_url[0].ioc_type, "url")

        # DigitalSide domain list
        _, _, doms = parse_text_domain_list(b"# header\nevil-domain.xyz\ngoogle.com\nreadme.md\n", allowlist=al)
        self.assertEqual([i.value for i in doms], ["evil-domain.xyz"])

        # Feodo populated + empty [] handled cleanly as ok/quiet
        _, _, feodo_full = parse_feodo_json(
            json.dumps([{"ip_address": "194.26.135.20", "port": 443, "malware": "Emotet"}]).encode(),
            allowlist=al,
        )
        self.assertEqual(len(feodo_full), 1)
        _, feodo_entries, feodo_empty = parse_feodo_json(b"[]", allowlist=al)
        self.assertEqual(feodo_entries, [])
        self.assertEqual(feodo_empty, [])

        # SSLBL IP + SHA1 + JA3
        _, _, ssl_ip = parse_sslbl_csv(b"# header\n2026-12-20 10:00:00,45.142.212.61,443\n", allowlist=al)
        self.assertEqual([(i.ioc_type, i.value) for i in ssl_ip], [("ip", "45.142.212.61")])
        sha1 = "b" * 40
        _, _, ssl_sha = parse_sslbl_csv(
            f"Listingdate,SHA1,Listingreason\n2026-12-20 10:00:00,{sha1},QakBot C2\n".encode(),
            allowlist=al,
        )
        self.assertEqual([(i.ioc_type, i.value) for i in ssl_sha], [("sha1", sha1)])
        ja3 = "c" * 32
        _, _, ssl_ja3 = parse_sslbl_csv(
            f"ja3_md5,first_seen,last_seen,listingreason\n{ja3},2026-12-20,2026-12-21,CobaltStrike\n".encode(),
            allowlist=al,
        )
        self.assertEqual([(i.ioc_type, i.value) for i in ssl_ja3], [("ja3", ja3)])

        # DShield CIDR
        _, _, dshield = parse_dshield_blocklist(
            b"# comment\nStart\tEnd\tNetmask\tAttacks\tName\n185.220.101.0\t185.220.101.255\t24\t9900\tEvilNet\n",
            allowlist=al,
        )
        self.assertEqual([(i.ioc_type, i.value) for i in dshield], [("cidr", "185.220.101.0/24")])

        # Spamhaus DROP NDJSON (skipping metadata record)
        drop_ndjson = (
            b'{"type":"metadata","timestamp":1700000000}\n'
            b'{"cidr":"185.220.102.0/24","sblid":"SBL123456","rir":"ripencc"}\n'
        )
        _, _, drop = parse_spamhaus_drop_json(drop_ndjson, allowlist=al)
        self.assertEqual([(i.ioc_type, i.value) for i in drop], [("cidr", "185.220.102.0/24")])

    def test_malpedia_matching_fp_guards_and_galaxy_parser(self) -> None:
        # Alias matches canonical family
        self.assertIn("Lumma Stealer", match_malware_families("Observed LummaC2 stealer logs today"))
        # Ambiguous single words without malware context MUST NOT false-positive
        self.assertEqual(match_malware_families("The travel agent wore a black jacket near cobalt glass"), [])
        # Galaxy JSON parsing
        galaxy = {
            "values": [
                {
                    "value": "win.fakefamily",
                    "description": "Test malware description",
                    "meta": {
                        "synonyms": ["FakeFam"],
                        "refs": ["https://example.org/fakefam"],
                        "attribution-confidence": "50",
                    },
                }
            ]
        }
        parsed = parse_malpedia_galaxy_json(json.dumps(galaxy).encode())
        self.assertEqual(len(parsed), 1)
        self.assertEqual(parsed[0]["name"], "win.fakefamily")
        self.assertEqual(parsed[0]["platform"], "win")
        self.assertIn("FakeFam", parsed[0]["aliases"])

        self.db.upsert_malware_families(parsed)
        fams = self.db.list_malware_families(search="FakeFam")
        self.assertEqual(len(fams), 1)

    def test_priority_enrichment_integrations_and_cache_ttl(self) -> None:
        # Save AbuseIPDB + CrowdSec + Malpedia keys encrypted, verify masking & zero public leakage
        for pid, secret in [
            ("abuseipdb", "ab_secret_key_1111"),
            ("crowdsec", "cs_secret_key_2222"),
            ("malpedia", "mp_secret_key_3333"),
        ]:
            saved, _ = save_integration_key(self.db, pid, secret)
            self.assertTrue(saved.configured)
            self.assertEqual(saved.key_source, "ui")
            self.assertNotIn(secret, saved.masked_key or "")
            raw = self.db.get_meta(f"integration_key_enc:{pid}")
            self.assertNotIn(secret, raw or "")

        for entry in list_public_integrations_metadata():
            self.assertIsNone(entry["masked_key"])

        # Seed linked/corroborated IP (should enrich first), unlinked IP, and CIDR (skipped)
        src = self.db.create_source(
            SourceCreate(
                name="FeedA",
                url="https://feeda.example/rss",
                category="adversary_campaign",
                feed_type="rss",
            )
        )
        now_iso = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
        self.db.upsert_article(
            {
                "source_id": src.id,
                "external_id": "a1",
                "title": "Active Exploitation CVE-2026-88001",
                "url": "https://feeda.example/a1",
                "summary": "Exploitation observed.",
                "published_at": now_iso,
                "cves": ["CVE-2026-88001"],
                "mitre_techniques": ["T1059"],
                "attack_vectors": ["C2 & Malware Tradecraft"],
                "threat_actors": [],
                "vendors": ["Microsoft"],
                "exploit_signals": [],
                "malware_families": ["Lumma Stealer"],
            }
        )
        rebuild_clusters(self.db)
        cl = self.db.list_clusters(limit=1)[0]

        linked_ioc = self.db.upsert_ioc(
            IOCCreate(ioc_type="ip", value="45.155.205.1", confidence=90, source_name="FeedA", malware_family="Lumma Stealer")
        )
        self.db.upsert_ioc(
            IOCCreate(ioc_type="ip", value="45.155.205.1", confidence=92, source_name="FeedB", malware_family="Lumma Stealer")
        )
        self.db.link_iocs_to_clusters()
        self.db.upsert_ioc(IOCCreate(ioc_type="ip", value="45.155.205.2", confidence=50, source_name="FeedC"))
        self.db.upsert_ioc(IOCCreate(ioc_type="cidr", value="185.220.101.0/24", confidence=85, source_name="DShield"))

        calls: list[str] = []
        mock_http = MagicMock()

        def fake_request(method: str, url: str, **kwargs):
            calls.append(url)
            if "internetdb.shodan.io" in url:
                return _FakeHttpResp(200, json.dumps({"ports": [443], "vulns": ["CVE-2026-88001"]}).encode())
            if "api.abuseipdb.com" in url:
                return _FakeHttpResp(
                    200,
                    json.dumps(
                        {
                            "data": {
                                "abuseConfidenceScore": 95,
                                "totalReports": 120,
                                "isp": "BulletproofHost",
                                "countryCode": "NL",
                            }
                        }
                    ).encode(),
                )
            if "cti.api.crowdsec.net" in url:
                return _FakeHttpResp(
                    200,
                    json.dumps(
                        {
                            "background_noise_score": 4,
                            "behaviors": [{"name": "http:exploit"}],
                            "classifications": {"classifications": [{"name": "scanner"}]},
                            "mitre_techniques": [{"name": "T1190"}],
                        }
                    ).encode(),
                )
            return _FakeHttpResp(404, b"{}")

        mock_http.request.side_effect = fake_request
        enriched = enrich_iocs(self.db, http=mock_http, max_lookups=1, max_abuseipdb_lookups=1, max_crowdsec_lookups=1)
        self.assertEqual(enriched, 1)
        # Cluster-linked & corroborated IP MUST have been chosen first; CIDR never queried
        self.assertTrue(any("45.155.205.1" in u for u in calls))
        self.assertFalse(any("45.155.205.2" in u for u in calls))
        self.assertFalse(any("185.220.101.0/24" in u for u in calls))

        refreshed = next(i for i in self.db.list_iocs() if i.id == linked_ioc.id)
        self.assertEqual(refreshed.enrichment["abuseipdb"]["abuse_confidence_score"], 95)
        self.assertEqual(refreshed.enrichment["crowdsec"]["behaviors"], ["http:exploit"])
        self.assertEqual(refreshed.enrichment["crowdsec"]["background_noise_score"], 4)
        self.assertGreaterEqual(refreshed.corroboration_count, 2)

        # Second pass immediately reuses 24h/72h cache for .1 and moves to .2
        calls.clear()
        enrich_iocs(self.db, http=mock_http, max_lookups=1, max_abuseipdb_lookups=1, max_crowdsec_lookups=1)
        self.assertFalse(any("45.155.205.1" in u for u in calls))
        self.assertTrue(any("45.155.205.2" in u for u in calls))
        self.assertIsNotNone(cl.id)

    def test_feed_quality_grades_and_digest_health_watch(self) -> None:
        now = datetime.now(timezone.utc)
        fresh_ts = (now - timedelta(hours=1)).isoformat()
        stale_ts = (now - timedelta(days=20)).isoformat()

        q_a = compute_source_quality_from_stats(
            feed_type="rss",
            enabled=True,
            poll_interval_minutes=60,
            last_fetched_at=fresh_ts,
            last_status="ok",
            last_new_item_at=fresh_ts,
            fetch_successes=10,
            fetch_failures=0,
            consecutive_failures=0,
            raw_items_seen=20,
            strict_gate_dropped=1,
            corroborated_items=8,
            unique_only_items=2,
            now_dt=now,
        )
        self.assertEqual(q_a.grade, "A")

        q_quiet = compute_source_quality_from_stats(
            feed_type="feodo_json",
            enabled=True,
            poll_interval_minutes=60,
            last_fetched_at=fresh_ts,
            last_status="ok",
            last_new_item_at=None,
            fetch_successes=5,
            fetch_failures=0,
            consecutive_failures=0,
            raw_items_seen=0,
            strict_gate_dropped=0,
            corroborated_items=0,
            unique_only_items=0,
            now_dt=now,
        )
        self.assertEqual(q_quiet.freshness_status, "quiet")

        q_fail = compute_source_quality_from_stats(
            feed_type="rss",
            enabled=True,
            poll_interval_minutes=60,
            last_fetched_at=fresh_ts,
            last_status="error",
            last_new_item_at=stale_ts,
            fetch_successes=10,
            fetch_failures=3,
            consecutive_failures=3,
            raw_items_seen=10,
            strict_gate_dropped=0,
            corroborated_items=0,
            unique_only_items=0,
            now_dt=now,
        )
        self.assertEqual(q_fail.grade, "F")
        self.assertLessEqual(q_fail.score, 39.0)

        # Trigger digest Feed Health & Staleness Watch via DB source telemetry
        bad_src = self.db.create_source(
            SourceCreate(name="Broken Feed", url="https://broken.example/rss", category="news", feed_type="rss")
        )
        for _ in range(3):
            self.db.update_source_fetch_status(bad_src.id, status="error", error="HTTP 503")
        md_brief = generate_briefing(self.db, BriefingRequest(cadence="daily", format="markdown"))
        html_brief = generate_briefing(self.db, BriefingRequest(cadence="daily", format="html"))
        self.assertIn("Feed Health & Staleness Watch", md_brief.content)
        self.assertIn("Broken Feed", md_brief.content)
        self.assertIn("Feed Health", html_brief.content)
        self.assertIn("Broken Feed", html_brief.content)

    def test_stix_taxii_and_api_endpoints_end_to_end(self) -> None:
        # Start mock TAXII 2.1 server
        taxii_port = _free_port()
        taxii_srv = HTTPServer(("127.0.0.1", taxii_port), _MockTaxiiHandler)
        t_thread = threading.Thread(target=taxii_srv.serve_forever, daemon=True)
        t_thread.start()
        try:
            root_url, cols, err = discover_taxii2_collections(
                f"http://127.0.0.1:{taxii_port}/taxii2/",
                auth_header_name="Authorization",
                auth_secret="Bearer taxii-secret-token-42",
            )
            self.assertIsNone(err)
            self.assertIsNotNone(root_url)
            self.assertEqual(cols[0]["id"], "col-active-c2")

            stats: dict = {}
            _, _, iocs, ferr = fetch_taxii2_feed(
                f"http://127.0.0.1:{taxii_port}/taxii2/",
                collection_id="col-active-c2",
                auth_header_name="Authorization",
                auth_secret="Bearer taxii-secret-token-42",
                allowlist=BenignAllowlist(),
                stats_out=stats,
            )
            self.assertIsNone(ferr)
            self.assertEqual([i.value for i in iocs], ["185.220.101.47"])
            self.assertEqual(iocs[0].malware_family, "Lumma Stealer")
            self.assertEqual(stats["dropped"], 1)

            # Seed one cluster with Malpedia family & CVE + IOC
            src = self.db.create_source(
                SourceCreate(
                    name="Private TAXII",
                    url=f"http://127.0.0.1:{taxii_port}/taxii2/",
                    category="adversary_campaign",
                    feed_type="taxii2",
                    taxii_collection_id="col-active-c2",
                    auth_header_name="Authorization",
                    auth_secret="Bearer taxii-secret-token-42",
                )
            )
            now_iso = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
            self.db.upsert_article(
                {
                    "source_id": src.id,
                    "external_id": "tx-1",
                    "title": "Lumma Stealer exploiting CVE-2026-77001",
                    "url": "https://example.org/lumma",
                    "summary": "LummaC2 stealer activity linked to Salt Typhoon.",
                    "published_at": now_iso,
                    "cves": ["CVE-2026-77001"],
                    "threat_actors": ["Salt Typhoon"],
                    "mitre_techniques": ["T1059"],
                    "attack_vectors": ["C2 & Malware Tradecraft"],
                    "vendors": ["Microsoft"],
                    "exploit_signals": [],
                    "malware_families": ["Lumma Stealer"],
                }
            )
            rebuild_clusters(self.db)
            cl = self.db.list_clusters(limit=1)[0]
            self.db.upsert_ioc(iocs[0])
            self.db.link_iocs_to_clusters()

            api_srv, api_thread, base = self._start_api()
            http = urllib3.PoolManager()
            try:
                # GET /api/sources exposes has_auth=True and ZERO secret fields
                r = http.request("GET", f"{base}/api/sources")
                self.assertEqual(r.status, 200)
                sources_json = json.loads(r.data.decode())
                raw_text = r.data.decode()
                self.assertNotIn("taxii-secret-token-42", raw_text)
                self.assertNotIn("auth_secret_enc", raw_text)
                priv = next(s for s in sources_json if s["name"] == "Private TAXII")
                self.assertTrue(priv["has_auth"])

                # GET /api/sources/quality
                rq = http.request("GET", f"{base}/api/sources/quality")
                self.assertEqual(rq.status, 200)
                qdata = json.loads(rq.data.decode())
                self.assertEqual(qdata["total_sources"], 65)
                self.assertIn("grade_counts", qdata)

                # GET /api/malware-families
                rm = http.request("GET", f"{base}/api/malware-families?active_only=true")
                self.assertEqual(rm.status, 200)
                mdata = json.loads(rm.data.decode())
                self.assertTrue(any(m["common_name"] == "Lumma Stealer" and m["cluster_count"] >= 1 for m in mdata))

                # GET /api/clusters/{id}/iocs
                rci = http.request("GET", f"{base}/api/clusters/{cl.id}/iocs")
                self.assertEqual(rci.status, 200)
                self.assertTrue(any(i["value"] == "185.220.101.47" for i in json.loads(rci.data.decode())))

                # GET /api/export/stix (cluster + iocs_only)
                rs = http.request("GET", f"{base}/api/export/stix?cluster_id={cl.id}")
                self.assertEqual(rs.status, 200)
                bundle = json.loads(rs.data.decode())
                self.assertEqual(bundle["type"], "bundle")
                types = {o["type"] for o in bundle["objects"]}
                for expected in ("identity", "marking-definition", "vulnerability", "malware", "indicator", "relationship", "report"):
                    self.assertIn(expected, types)

                ri = http.request("GET", f"{base}/api/export/stix?iocs_only=true")
                self.assertEqual(ri.status, 200)
                ibundle = json.loads(ri.data.decode())
                self.assertTrue(any(o["type"] == "indicator" for o in ibundle["objects"]))

                # POST /api/iocs/import-stix (malicious imported, benign dropped)
                imp_payload = {
                    "source_name": "Partner STIX Feed",
                    "bundle": {
                        "type": "bundle",
                        "objects": [
                            {
                                "type": "indicator",
                                "spec_version": "2.1",
                                "id": "indicator--99999999-9999-4999-8999-999999999999",
                                "pattern": "[ipv4-addr:value = '91.92.240.99']",
                                "confidence": 88,
                            },
                            {
                                "type": "indicator",
                                "spec_version": "2.1",
                                "id": "indicator--88888888-8888-4888-8888-888888888888",
                                "pattern": "[domain-name:value = 'github.com']",
                                "confidence": 50,
                            },
                        ],
                    },
                }
                rimp = http.request(
                    "POST",
                    f"{base}/api/iocs/import-stix",
                    body=json.dumps(imp_payload).encode(),
                    headers={"Content-Type": "application/json"},
                )
                self.assertEqual(rimp.status, 200)
                imp_res = json.loads(rimp.data.decode())
                self.assertEqual(imp_res["iocs_imported"], 1)
                self.assertEqual(imp_res["iocs_dropped_allowlist"], 1)
            finally:
                api_srv.should_exit = True
                api_thread.join(timeout=5)
        finally:
            taxii_srv.shutdown()
            taxii_srv.server_close()


if __name__ == "__main__":
    unittest.main()

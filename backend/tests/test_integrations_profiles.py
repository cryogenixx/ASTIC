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
from astic.database import Database
from astic.demo_data import seed_demo_data
from astic.enrichment import (
    _parse_cve_org_record,
    _parse_nvd_cve_record,
    compute_exploit_maturity,
)
from astic.ingestion import (
    _should_keep_entry,
    parse_apple_security_html,
    parse_broadcom_vmsa_json,
    parse_k8s_cve_json,
    parse_redhat_cvrf_json,
)
from astic.integrations import (
    get_integration_key,
    list_integrations,
    list_public_integrations_metadata,
    save_integration_key,
)
from astic.models import ClientProfileCreate, CveEnrichment, IOCCreate, SourceOut
from astic.relevance import score_cluster_relevance
from astic.static_site import export_static_site


class TestIntegrationsProfilesAndEnrichment(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "test_astic.db"
        self.db = Database(self.db_path)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_integrations_encrypted_key_storage_and_abusech_unlock(self) -> None:
        # Initially unconfigured (unless env var set)
        items = list_integrations(self.db)
        by_id = {i.id: i for i in items}
        self.assertIn("vulncheck", by_id)
        self.assertIn("nvd", by_id)
        self.assertIn("greynoise", by_id)
        self.assertIn("otx", by_id)
        self.assertIn("abusech", by_id)
        self.assertIn("cisa_ssvc", by_id)
        self.assertTrue(by_id["cisa_ssvc"].configured)
        self.assertEqual(by_id["cisa_ssvc"].key_source, "keyless")
        self.assertTrue(len(by_id["vulncheck"].setup_steps) >= 3)

        # Save VulnCheck key -> encrypted in metadata, masked in output
        saved, unlocked = save_integration_key(self.db, "vulncheck", "vc_super_secret_token_1234")
        self.assertEqual(unlocked, 0)
        self.assertTrue(saved.configured)
        self.assertEqual(saved.key_source, "ui")
        self.assertNotIn("super_secret", saved.masked_key or "")
        self.assertEqual(get_integration_key(self.db, "vulncheck"), "vc_super_secret_token_1234")

        raw_meta = self.db.get_meta("integration_key_enc:vulncheck")
        self.assertIsNotNone(raw_meta)
        self.assertNotIn("vc_super_secret_token_1234", raw_meta or "")

        # Save abuse.ch key -> automatically unlocks the 3 disabled abuse.ch feeds
        ab_saved, ab_unlocked = save_integration_key(self.db, "abusech", "abusech_free_key_9999")
        self.assertTrue(ab_saved.configured)
        self.assertGreaterEqual(ab_unlocked, 3)

        # Clear key -> removes stored UI key
        cleared, _ = save_integration_key(self.db, "vulncheck", "")
        self.assertIsNone(self.db.get_meta("integration_key_enc:vulncheck"))
        self.assertNotEqual(cleared.key_source, "ui")

        # Static export metadata MUST NEVER leak any key
        pub = list_public_integrations_metadata()
        for entry in pub:
            self.assertIsNone(entry["masked_key"])

    def test_tier1_psirt_parsers_and_security_noise_filter(self) -> None:
        # Kubernetes Official CVE JSON
        k8s_json = json.dumps(
            {
                "title": "Kubernetes Official CVE Feed",
                "items": [
                    {
                        "id": "CVE-2026-124275",
                        "title": "CRD Data Race RCE in kube-apiserver",
                        "summary": "Critical control-plane RCE via CRD updates.",
                        "url": "https://github.com/kubernetes/kubernetes/issues/99999",
                        "date_published": "2026-12-08T12:00:00Z",
                    }
                ],
            }
        ).encode("utf-8")
        _, k8s_entries = parse_k8s_cve_json(k8s_json)
        self.assertEqual(len(k8s_entries), 1)
        self.assertIn("CVE-2026-124275", k8s_entries[0]["title"])

        # Apple Security Releases HTML (skips 'no published CVE entries' rows)
        apple_html = b"""
        <table>
          <tr><td><a href="/en-us/150141">iOS 27.3.1 and iPadOS 27.3.1</a></td><td>iPhone 11 and later</td><td>21 Dec 2026</td></tr>
          <tr><td>HomeView Software Version 27.2.2 This update has no published CVE entries.</td><td>Apple HomeView</td><td>02 Dec 2026</td></tr>
        </table>
        """
        _, apple_entries = parse_apple_security_html(apple_html)
        self.assertEqual(len(apple_entries), 1)
        self.assertIn("iOS 27.3.1", apple_entries[0]["title"])
        self.assertEqual(apple_entries[0]["url"], "https://support.apple.com/en-us/150141")

        # VMware by Broadcom VMSA JSON
        vmsa_json = json.dumps(
            {
                "data": {
                    "list": [
                        {
                            "documentId": "VMSA-2026-0012",
                            "title": "VMSA-2026-0012: VMware ESXi and vCenter updates",
                            "severity": "Critical",
                            "affectedCve": "CVE-2026-149556",
                            "notificationUrl": "/web/ecx/support-content-notification/-/external/content/SecurityAdvisories/0/30001",
                            "published": "2026-12-18",
                        }
                    ]
                }
            }
        ).encode("utf-8")
        _, vmsa_entries = parse_broadcom_vmsa_json(vmsa_json)
        self.assertEqual(len(vmsa_entries), 1)
        self.assertIn("CVE-2026-149556", vmsa_entries[0]["summary"])
        self.assertTrue(vmsa_entries[0]["url"].startswith("https://support.broadcom.com/"))

        # Red Hat Security Data API (skips Low severity)
        rh_json = json.dumps(
            [
                {
                    "RHSA": "RHSA-2026:9001",
                    "severity": "Important",
                    "CVEs": ["CVE-2026-114938"],
                    "released_packages": ["java-21-openjdk"],
                    "released_on": "2026-12-15T00:00:00Z",
                },
                {
                    "RHSA": "RHSA-2026:9002",
                    "severity": "Low",
                    "CVEs": ["CVE-2026-00001"],
                    "released_packages": ["minor-pkg"],
                    "released_on": "2026-12-15T00:00:00Z",
                },
            ]
        ).encode("utf-8")
        _, rh_entries = parse_redhat_cvrf_json(rh_json)
        self.assertEqual(len(rh_entries), 1)
        self.assertIn("RHSA-2026:9001", rh_entries[0]["title"])

        # Smart security-only noise filter for Chrome Releases
        chrome_src = SourceOut(
            id=1,
            name="Google Chrome Security Releases",
            url="https://chromereleases.googleblog.com/feeds/posts/default?alt=rss&redirect=false",
            category="vendor_advisory",
            feed_type="rss",
            enabled=True,
            trust_weight=1.4,
            poll_interval_minutes=120,
            tags=["chrome", "security-only-filter"],
            created_at="2026-12-22T00:00:00Z",
        )
        noisy = {"title": "Chrome Dev for Desktop Update", "summary": "This release includes stability and performance improvements."}
        sec_fix = {"title": "Stable Channel Update for Desktop", "summary": "Addresses High CVE-2026-77777 use after free in V8."}
        self.assertFalse(_should_keep_entry(chrome_src, noisy))
        self.assertTrue(_should_keep_entry(chrome_src, sec_fix))

    def test_ssvc_cpe_and_exploit_maturity_upgrades(self) -> None:
        cve_org_payload = {
            "containers": {
                "cna": {
                    "title": "Fortinet FortiOS SSL-VPN Heap Overflow",
                    "descriptions": [{"lang": "en", "value": "Remote code execution in FortiOS SSL-VPN."}],
                    "affected": [
                        {
                            "vendor": "Fortinet",
                            "product": "FortiOS",
                            "cpes": ["cpe:2.3:o:fortinet:fortios:7.4.0:*:*:*:*:*:*:*"],
                        }
                    ],
                    "metrics": [{"cvssV3_1": {"baseScore": 9.8, "baseSeverity": "CRITICAL", "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}],
                },
                "adp": [
                    {
                        "metrics": [
                            {
                                "other": {
                                    "type": "ssvc",
                                    "content": {
                                        "options": [
                                            {"Exploitation": "active"},
                                            {"Automatable": "yes"},
                                            {"Technical Impact": "total"},
                                        ]
                                    },
                                }
                            }
                        ]
                    }
                ],
            }
        }
        parsed = _parse_cve_org_record("CVE-2026-99001", cve_org_payload)
        self.assertEqual(parsed["ssvc_exploitation"], "active")
        self.assertEqual(parsed["ssvc_automatable"], "yes")
        self.assertEqual(parsed["ssvc_technical_impact"], "total")
        self.assertIn("cpe:2.3:o:fortinet:fortios:7.4.0:*:*:*:*:*:*:*", parsed["cpes"])
        self.assertIn("Fortinet FortiOS", parsed["affected_products"])

        # NVD CPE extraction
        nvd_payload = {
            "vulnerabilities": [
                {
                    "cve": {
                        "descriptions": [{"lang": "en", "value": "Auth bypass in Okta Access Gateway."}],
                        "configurations": [
                            {"nodes": [{"cpeMatch": [{"criteria": "cpe:2.3:a:okta:access_gateway:2026.1:*:*:*:*:*:*:*"}]}]}
                        ],
                        "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.1, "baseSeverity": "CRITICAL"}}]},
                    }
                }
            ]
        }
        nvd_parsed = _parse_nvd_cve_record("CVE-2026-99002", nvd_payload)
        assert nvd_parsed is not None
        self.assertIn("cpe:2.3:a:okta:access_gateway:2026.1:*:*:*:*:*:*:*", nvd_parsed["cpes"])
        self.assertIn("okta access gateway", nvd_parsed["affected_products"])

        # Maturity upgrades from VulnCheck KEV, SSVC Active, and Nuclei template
        self.assertEqual(compute_exploit_maturity(in_vulncheck_kev=True), "weaponized_kev")
        self.assertEqual(compute_exploit_maturity(ssvc_exploitation="active"), "active_exploitation")
        self.assertEqual(compute_exploit_maturity(has_nuclei_template=True), "poc_available")

        # Persist and reload new CVE fields + IOC enrichment
        self.db.upsert_cve(
            CveEnrichment(
                cve_id="CVE-2026-99001",
                cvss_score=9.8,
                ssvc_exploitation="active",
                ssvc_automatable="yes",
                ssvc_technical_impact="total",
                in_vulncheck_kev=True,
                vulncheck_xdb_count=3,
                has_nuclei_template=True,
                nuclei_template_url="https://github.com/projectdiscovery/nuclei-templates/blob/main/http/cves/2026/CVE-2026-99001.yaml",
                cpes=["cpe:2.3:o:fortinet:fortios:7.4.0:*:*:*:*:*:*:*"],
                affected_products=["Fortinet FortiOS"],
            )
        )
        reloaded = self.db.get_cves_map(["CVE-2026-99001"])["CVE-2026-99001"]
        self.assertEqual(reloaded.ssvc_exploitation, "active")
        self.assertTrue(reloaded.in_vulncheck_kev)
        self.assertEqual(reloaded.vulncheck_xdb_count, 3)
        self.assertTrue(reloaded.has_nuclei_template)
        self.assertIn("Fortinet FortiOS", reloaded.affected_products)

        ioc = self.db.upsert_ioc(IOCCreate(ioc_type="ip", value="198.51.100.77", malware_family="Lumma"))
        self.db.update_ioc_enrichment(
            ioc.id,
            {"shodan": {"ports": [443, 8443], "vulns": ["CVE-2026-99001"]}, "greynoise": {"riot": False, "noise": True, "classification": "malicious"}},
            add_tags=["greynoise-malicious"],
        )
        listed = self.db.list_iocs(search="198.51.100.77")
        self.assertEqual(len(listed), 1)
        self.assertEqual(listed[0].enrichment["shodan"]["ports"], [443, 8443])
        self.assertIn("greynoise-malicious", listed[0].tags)

    def test_client_profiles_relevance_api_and_static_opsec(self) -> None:
        seed_demo_data(self.db)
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
            # Create a Fortinet/Healthcare client profile via REST API
            resp = http.request(
                "POST",
                f"{base}/api/profiles",
                body=json.dumps(
                    {
                        "name": "Client Alpha — Healthcare Edge",
                        "description": "FortiGate VPN + Windows AD",
                        "vendors": ["Fortinet"],
                        "products": ["FortiOS"],
                        "sectors": ["Healthcare"],
                        "countries": ["United States"],
                        "domains": ["alphahealth.example"],
                        "keywords": ["SSL-VPN"],
                    }
                ).encode("utf-8"),
                headers={"Content-Type": "application/json"},
            )
            self.assertEqual(resp.status, 201)
            prof_id = json.loads(resp.data.decode("utf-8"))["id"]

            # Query clusters with profile_id + relevance sort
            cl_resp = http.request("GET", f"{base}/api/clusters?profile_id={prof_id}&sort=relevance")
            self.assertEqual(cl_resp.status, 200)
            clusters = json.loads(cl_resp.data.decode("utf-8"))
            self.assertGreater(len(clusters), 0)
            top = clusters[0]
            self.assertIsNotNone(top["relevance"])
            self.assertGreater(top["relevance"]["score"], 0)
            self.assertTrue(len(top["relevance"]["matched_reasons"]) > 0)

            # Filter relevant_only=true
            rel_resp = http.request("GET", f"{base}/api/clusters?profile_id={prof_id}&relevant_only=true")
            self.assertEqual(rel_resp.status, 200)
            rel_only = json.loads(rel_resp.data.decode("utf-8"))
            self.assertTrue(all(c["relevance"]["score"] > 0 for c in rel_only))

            # Integrations API endpoints work end-to-end
            int_list = http.request("GET", f"{base}/api/integrations")
            self.assertEqual(int_list.status, 200)
            int_items = json.loads(int_list.data.decode("utf-8"))
            self.assertTrue(any(p["id"] == "vulncheck" for p in int_items))

            save_resp = http.request(
                "PUT",
                f"{base}/api/integrations/otx",
                body=json.dumps({"api_key": "otx_demo_key_1234567890"}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
            )
            self.assertEqual(save_resp.status, 200)
            self.assertEqual(json.loads(save_resp.data.decode("utf-8"))["integration"]["key_source"], "ui")

            # Static site export MUST export secret-free integrations.json and NEVER export client profiles or keys
            out_dir = Path(self.tmp.name) / "_site"
            export_static_site(self.db, out_dir, fallback_demo=False)
            int_json_path = out_dir / "api-data" / "integrations.json"
            self.assertTrue(int_json_path.exists())
            raw_int = int_json_path.read_text(encoding="utf-8")
            self.assertNotIn("otx_demo_key_1234567890", raw_int)
            self.assertFalse((out_dir / "api-data" / "profiles.json").exists())
        finally:
            server.should_exit = True
            thread.join(timeout=5)


if __name__ == "__main__":
    unittest.main()

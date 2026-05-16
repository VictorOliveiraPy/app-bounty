import unittest

from apisec.gui import (
    hosts_from_crt_rows,
    parse_manual_subdomains,
    parse_scan_request,
)


class GuiTests(unittest.TestCase):
    def test_parse_scan_request_builds_provider_free_request(self):
        req = parse_scan_request({
            "authorized": True,
            "program_name": "Example bounty",
            "target": "https://www.example.com",
            "base_domain": "example.com",
            "checks": ["headers", "tls"],
            "profile": "passive",
            "timeout": "5",
            "request_budget": "12",
        })

        self.assertEqual(req.target_host, "www.example.com")
        self.assertEqual(req.base_domain, "example.com")
        self.assertEqual(req.checks, ("headers", "tls"))
        self.assertEqual(req.profile, "passive")
        self.assertEqual(req.request_budget, 12)
        self.assertTrue(req.audit_probe_sqli)
        self.assertTrue(req.audit_auto_fuzz)
        self.assertEqual(req.audit_max_auto_fuzz_probes, 30)
        self.assertTrue(req.audit_api_focus)
        self.assertTrue(req.audit_critical_focus)
        self.assertEqual(req.audit_max_critical_probes, 20)
        self.assertFalse(req.audit_rigorous)

    def test_parse_scan_request_rigorous_expands_audit_limits(self):
        req = parse_scan_request({
            "authorized": True,
            "target": "https://www.example.com",
            "base_domain": "example.com",
            "checks": ["headers"],
            "audit_rigorous": True,
            "request_budget": "10",
            "audit_max_depth": "1",
            "audit_max_urls": "10",
        })

        self.assertTrue(req.audit_rigorous)
        self.assertEqual(req.request_budget, 800)
        self.assertEqual(req.audit_max_depth, 4)
        self.assertEqual(req.audit_max_urls, 300)
        self.assertTrue(req.audit_history)
        self.assertTrue(req.audit_response_diff)
        self.assertTrue(req.audit_probe_sqli)
        self.assertTrue(req.audit_auto_fuzz)
        self.assertEqual(req.audit_max_auto_fuzz_probes, 60)
        self.assertTrue(req.audit_api_focus)
        self.assertTrue(req.audit_critical_focus)
        self.assertEqual(req.audit_max_critical_probes, 60)

    def test_parse_scan_request_accepts_advanced_plan_options(self):
        req = parse_scan_request({
            "authorized": True,
            "target": "https://www.example.com",
            "base_domain": "example.com",
            "checks": ["headers"],
            "enable_advanced_plan": True,
            "advanced_oob_domain": "oob.example.net",
        })

        self.assertTrue(req.enable_advanced_plan)
        self.assertEqual(req.advanced_oob_domain, "oob.example.net")

    def test_advanced_plan_rejects_url_in_oob_or_openapi_fields(self):
        with self.assertRaisesRegex(ValueError, "Dominio OOB"):
            parse_scan_request({
                "authorized": True,
                "target": "https://www.example.com",
                "base_domain": "example.com",
                "checks": ["headers"],
                "enable_advanced_plan": True,
                "advanced_oob_domain": "https://openai.com/",
            })
        with self.assertRaisesRegex(ValueError, "OpenAPI local"):
            parse_scan_request({
                "authorized": True,
                "target": "https://www.example.com",
                "base_domain": "example.com",
                "checks": ["headers"],
                "enable_advanced_plan": True,
                "advanced_openapi_spec": "https://openai.com/",
            })

    def test_parse_scan_request_requires_authorization(self):
        with self.assertRaisesRegex(ValueError, "autorizacao"):
            parse_scan_request({
                "target": "example.com",
                "checks": ["headers"],
            })

    def test_subdomains_require_wildcard_confirmation(self):
        with self.assertRaisesRegex(ValueError, "subdominios"):
            parse_scan_request({
                "authorized": True,
                "target": "example.com",
                "include_subdomains": True,
                "subdomains_authorized": False,
            })

    def test_manual_subdomains_must_stay_in_base_domain(self):
        self.assertEqual(
            parse_manual_subdomains("api.example.com\napp.example.com", "example.com"),
            ["api.example.com", "app.example.com"],
        )
        with self.assertRaisesRegex(ValueError, "fora do dominio"):
            parse_manual_subdomains("api.other.com", "example.com")

    def test_hosts_from_crt_rows_filters_and_dedupes(self):
        rows = [
            {"name_value": "*.api.example.com\nwww.example.com\nbad_other.com"},
            {"common_name": "www.example.com"},
            {"name_value": "internal_api.example.com"},
        ]

        self.assertEqual(
            hosts_from_crt_rows(rows, "example.com", limit=10),
            ["api.example.com", "www.example.com"],
        )


if __name__ == "__main__":
    unittest.main()

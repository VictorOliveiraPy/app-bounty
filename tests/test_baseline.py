import json
import os
import tempfile
import unittest

from apisec.baseline import diff_files, diff_payloads


class BaselineDiffTests(unittest.TestCase):
    def test_web_findings_added_resolved_and_evidence_changed(self):
        baseline = {
            "target": "https://example.test",
            "findings": [
                {
                    "severity": "low",
                    "title": "Weak CSP",
                    "check": "headers",
                    "category": "requires chaining",
                    "evidence": "default-src *",
                },
                {
                    "severity": "medium",
                    "title": "Debug header",
                    "check": "debug",
                    "category": "hardening issue",
                    "evidence": "X-Debug: 1",
                },
            ],
        }
        current = {
            "target": "https://example.test",
            "findings": [
                {
                    "severity": "low",
                    "title": "Weak CSP",
                    "check": "headers",
                    "category": "requires chaining",
                    "evidence": "script-src 'unsafe-inline'",
                },
                {
                    "severity": "high",
                    "title": "Password form over HTTP",
                    "check": "content",
                    "category": "exploitable vulnerability",
                    "evidence": "http://example.test/login",
                },
            ],
        }

        result = diff_payloads(baseline, current)

        self.assertEqual(result["summary"]["added"], 1)
        self.assertEqual(result["summary"]["resolved"], 1)
        self.assertEqual(result["summary"]["evidence_changed"], 1)
        self.assertEqual(result["summary"]["highest_added_severity"], "high")
        self.assertEqual(result["added"][0]["title"], "Password form over HTTP")
        self.assertEqual(result["resolved"][0]["title"], "Debug header")

    def test_severity_change_is_classified_without_added_noise(self):
        baseline = {
            "findings": [{
                "severity": "low",
                "title": "Cache policy",
                "check": "cache",
                "category": "hardening issue",
                "evidence": "Cache-Control missing",
            }]
        }
        current = {
            "findings": [{
                "severity": "medium",
                "title": "Cache policy",
                "check": "cache",
                "category": "hardening issue",
                "evidence": "Cache-Control missing",
            }]
        }

        result = diff_payloads(baseline, current)

        self.assertEqual(result["summary"]["added"], 0)
        self.assertEqual(result["summary"]["resolved"], 0)
        self.assertEqual(result["summary"]["severity_changed"], 1)
        self.assertEqual(result["severity_changed"][0]["direction"], "worsened")

    def test_audit_inventory_diffs_parameter_hints_and_js_endpoints(self):
        baseline = {
            "target": "https://example.test",
            "findings": [],
            "parameter_hints": [{
                "name": "user_id",
                "category": "id_fields",
                "source": "https://example.test/app.js",
                "context": "javascript",
            }],
            "javascript": [{
                "url": "https://example.test/app.js",
                "endpoints": ["https://example.test/api/v1/users"],
            }],
        }
        current = {
            "target": "https://example.test",
            "findings": [],
            "parameter_hints": [
                {
                    "name": "user_id",
                    "category": "id_fields",
                    "source": "https://example.test/app.js",
                    "context": "javascript",
                },
                {
                    "name": "redirect_url",
                    "category": "redirect_fields",
                    "source": "https://example.test/app.js",
                    "context": "javascript",
                },
            ],
            "javascript": [{
                "url": "https://example.test/app.js",
                "endpoints": [
                    "https://example.test/api/v1/users",
                    "https://example.test/api/v1/admin",
                ],
            }],
        }

        result = diff_payloads(baseline, current)
        added_titles = {item["title"] for item in result["added"]}

        self.assertIn("Parameter hint redirect_url", added_titles)
        self.assertIn("JavaScript endpoint https://example.test/api/v1/admin", added_titles)

    def test_diff_files_writes_private_outputs(self):
        with tempfile.TemporaryDirectory() as td:
            baseline = os.path.join(td, "baseline.json")
            current = os.path.join(td, "current.json")
            json_out = os.path.join(td, "diff.json")
            md_out = os.path.join(td, "diff.md")
            with open(baseline, "w") as f:
                json.dump({"findings": []}, f)
            with open(current, "w") as f:
                json.dump({"findings": []}, f)

            diff_files(baseline, current, json_out=json_out, md_out=md_out)

            self.assertTrue(os.path.exists(json_out))
            self.assertTrue(os.path.exists(md_out))
            self.assertEqual(os.stat(json_out).st_mode & 0o777, 0o600)
            self.assertEqual(os.stat(md_out).st_mode & 0o777, 0o600)


if __name__ == "__main__":
    unittest.main()

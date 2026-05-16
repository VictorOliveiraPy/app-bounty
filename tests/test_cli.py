import json
import os
import subprocess
import sys
import tempfile
import textwrap
import unittest


class CliTests(unittest.TestCase):
    def run_cli(self, *args):
        return subprocess.run(
            [sys.executable, "-m", "apisec", *args],
            check=False,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )

    def test_missing_test_selection_exits_nonzero(self):
        result = self.run_cli("test", "run")
        self.assertEqual(result.returncode, 2)
        self.assertIn("Provide test IDs", result.stdout)

    def test_unknown_test_id_exits_nonzero(self):
        result = self.run_cli("test", "run", "NOPE")
        self.assertEqual(result.returncode, 2)
        self.assertIn("Unknown test_id", result.stdout)

    def test_scan_bad_target_exits_nonzero(self):
        result = self.run_cli("scan", "ftp://example.test", "--yes")
        self.assertEqual(result.returncode, 1)
        self.assertIn("Scan failed", result.stdout)

    def test_scan_outside_scope_exits_nonzero_before_network(self):
        result = self.run_cli("scan", "example.com", "--yes")
        self.assertEqual(result.returncode, 1)
        self.assertIn("outside scope", result.stdout)

    def test_passive_openapi_import_cli(self):
        with tempfile.TemporaryDirectory() as td:
            spec = os.path.join(td, "openapi.yaml")
            json_out = os.path.join(td, "inventory.json")
            md_out = os.path.join(td, "inventory.md")
            with open(spec, "w") as f:
                f.write(textwrap.dedent("""
                openapi: 3.0.3
                info:
                  title: CLI API
                  version: "1"
                paths:
                  /health:
                    get:
                      responses:
                        "200":
                          description: ok
                """))

            result = self.run_cli("openapi", "import", spec,
                                  "--json-out", json_out, "--md-out", md_out)

            self.assertEqual(result.returncode, 0, result.stdout)
            self.assertIn("OpenAPI import complete", result.stdout)
            self.assertTrue(os.path.exists(json_out))
            self.assertTrue(os.path.exists(md_out))

    def test_audit_help_exposes_rigorous_mode(self):
        result = self.run_cli("audit", "--help")

        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn("--rigorous", result.stdout)

    def test_openapi_security_cli(self):
        with tempfile.TemporaryDirectory() as td:
            spec = os.path.join(td, "openapi.yaml")
            json_out = os.path.join(td, "api_security.json")
            md_out = os.path.join(td, "api_security.md")
            with open(spec, "w") as f:
                f.write(textwrap.dedent("""
                openapi: 3.0.3
                info:
                  title: CLI API Security
                  version: "1"
                paths:
                  /graphql:
                    post:
                      security: []
                      responses:
                        "200":
                          description: ok
                """))

            result = self.run_cli("openapi", "security", spec,
                                  "--json-out", json_out, "--md-out", md_out)

            self.assertEqual(result.returncode, 0, result.stdout)
            self.assertIn("API security review complete", result.stdout)
            self.assertTrue(os.path.exists(json_out))
            self.assertTrue(os.path.exists(md_out))

    def test_advanced_plan_cli(self):
        with tempfile.TemporaryDirectory() as td:
            json_out = os.path.join(td, "advanced.json")
            md_out = os.path.join(td, "advanced.md")

            result = self.run_cli(
                "advanced", "plan", "https://example.test",
                "--yes",
                "--scope-domain", "example.test",
                "--oob-domain", "oob.example.net",
                "--json-out", json_out,
                "--md-out", md_out,
            )

            self.assertEqual(result.returncode, 0, result.stdout)
            self.assertIn("Advanced safe plan complete", result.stdout)
            self.assertTrue(os.path.exists(json_out))
            self.assertTrue(os.path.exists(md_out))

    def test_baseline_diff_cli_fail_on_added(self):
        with tempfile.TemporaryDirectory() as td:
            baseline = os.path.join(td, "baseline.json")
            current = os.path.join(td, "current.json")
            with open(baseline, "w") as f:
                json.dump({"findings": []}, f)
            with open(current, "w") as f:
                json.dump({
                    "findings": [{
                        "severity": "low",
                        "title": "New finding",
                        "check": "headers",
                        "category": "hardening issue",
                        "evidence": "x",
                    }]
                }, f)

            result = self.run_cli("baseline", "diff", baseline, current,
                                  "--json-out", os.path.join(td, "diff.json"),
                                  "--md-out", os.path.join(td, "diff.md"),
                                  "--fail-on-added")

            self.assertEqual(result.returncode, 1, result.stdout)
            self.assertIn("Baseline diff complete", result.stdout)


if __name__ == "__main__":
    unittest.main()

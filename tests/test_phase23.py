import asyncio
import os
import tempfile
import textwrap
import unittest

from apisec.audit import AuditResult, ParameterProbeResult
from apisec.audit_plugins import run_audit_plugins
from apisec.auto_fuzz import AutoFuzzResult
from apisec.bugbounty_formatter import render_bugcrowd
from apisec.fingerprinter import detect_technologies
from apisec.findings import make_finding
from apisec.history_scanner import findings_from_history, HistoricalURL
from apisec.response_diff import compare_responses, ResponseDiffResult
from apisec.sqli import SqlInjectionProbeResult
from apisec.webscan import ScanResult


class Phase23Tests(unittest.TestCase):
    def test_fingerprinter_detects_frameworks_passively(self):
        fingerprints = detect_technologies(
            {"Server": "cloudflare", "Set-Cookie": "laravel_session=abc"},
            '<meta name="generator" content="WordPress 6.4"><script src="/_next/static/build/app.js"></script>',
            ["/wp-content/app.js"],
        )
        names = {item.name for item in fingerprints}

        self.assertIn("Laravel", names)
        self.assertIn("WordPress", names)
        self.assertIn("Next.js", names)

    def test_history_finding_flags_interesting_urls(self):
        findings = findings_from_history([
            HistoricalURL("https://example.test/.git/config", interesting=True),
            HistoricalURL("https://example.test/about", interesting=False),
        ])

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].check, "history")
        self.assertEqual(findings[0].finding_type, "observation")

    def test_response_diff_detects_status_and_structure_changes(self):
        status_diff = compare_responses(200, "<html>ok</html>", 404, "missing")
        structure_diff = compare_responses(
            200,
            "<html><main><p>alpha beta gamma</p></main></html>",
            200,
            '{"error":"not found","code":404}',
        )

        self.assertEqual(status_diff["reason"], "status_code")
        self.assertEqual(structure_diff["reason"], "content_structure")

    def test_bugbounty_formatter_includes_curl(self):
        result = _audit_result([make_finding(
            check="parameters",
            severity="low",
            title="Review reflected parameter",
            evidence="q reflected",
            recommendation="Encode output",
            curl_command="curl -i https://example.test/?q=x",
        )])

        report = render_bugcrowd(result)

        self.assertIn("Bugcrowd Submission Draft", report)
        self.assertIn("curl -i https://example.test/?q=x", report)

    def test_audit_plugin_loader_runs_local_plugin(self):
        with tempfile.TemporaryDirectory() as td:
            plugin_path = os.path.join(td, "custom_check.py")
            with open(plugin_path, "w") as f:
                f.write(textwrap.dedent("""
                from apisec.findings import make_finding

                class Plugin:
                    name = "Custom"
                    def check(self, result):
                        return [make_finding(
                            check="custom",
                            severity="info",
                            title="Custom observation",
                            evidence=result.target,
                            recommendation="Review manually",
                        )]
                """))

            runs = run_audit_plugins(_audit_result([]), [plugin_path])

        self.assertEqual(len(runs), 1)
        self.assertIsNone(runs[0].error)
        self.assertEqual(runs[0].findings[0].check, "custom")


def _audit_result(findings):
    scan = ScanResult(
        target="https://example.test",
        final_url="https://example.test/",
        status_code=200,
        checked_at="2026-01-01T00:00:00Z",
        profile="passive",
        checks_run=["headers"],
        findings=[],
        notes=[],
    )
    return AuditResult(
        target="https://example.test",
        final_url="https://example.test/",
        checked_at="2026-01-01T00:00:00Z",
        profile="passive",
        checks_run=["headers"],
        web_scan=scan,
        crawl=None,
        javascript=[],
        parameter_hints=[],
        parameter_probes=ParameterProbeResult(),
        response_diffs=ResponseDiffResult(),
        sqli_probes=SqlInjectionProbeResult(),
        auto_fuzz=AutoFuzzResult(),
        api_focus=None,
        critical_focus=None,
        fingerprints=[],
        historical_urls=[],
        nuclei_command="nuclei -u https://example.test/ -t cves/ -t exposures/ -stats",
        findings=findings,
        notes=[],
    )


if __name__ == "__main__":
    unittest.main()

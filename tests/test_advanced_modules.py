import json
import os
import tempfile
import textwrap
import unittest

from apisec.advanced_plan import build_advanced_plan, write_advanced_json, write_advanced_markdown
from apisec.browser_automation import analyze_dom_snapshot, build_browser_crawl_plan, findings_from_dom_analysis
from apisec.compliance import AdaptiveRateState, BudgetTracker, RequestLogEntry, StructuredRequestLogger, check_safe_harbor
from apisec.heuristics import FeedbackStore, ResponseMetric, deduplicate_findings, detect_anomalies, priority_score, validate_context
from apisec.idor_access_control import (
    build_idor_probe_plan,
    compare_access_responses,
    discover_id_candidates,
    finding_from_access_comparison,
    variant_url,
)
from apisec.oob_detection import analyze_callbacks, build_interactsh_commands, build_oob_plan, load_callbacks_from_jsonl
from apisec.pro_report import export_github_issue_markdown, export_jira_json, render_dashboard_html, render_platform_report
from apisec.recon import build_recon_plan, classify_exposed_files, generate_subdomain_candidates, parse_crtsh_names, recon_findings_from_assets
from apisec.findings import make_finding
from apisec.smart_fuzzing import build_fuzzing_plan, detect_reflection
from apisec.vuln_chaining import build_chains, chain_findings, estimate_cvss


class AdvancedModuleTests(unittest.TestCase):
    def test_oob_plan_and_callback_analysis(self):
        plan = build_oob_plan("https://example.test", "oob.example.net", scan_id="scan1")
        enabled = [item for item in plan["payloads"] if item["enabled_by_default"]]
        disabled = [item for item in plan["payloads"] if not item["enabled_by_default"]]

        self.assertGreater(len(enabled), 3)
        self.assertTrue(any(item["kind"] == "blind-xxe" for item in disabled))
        self.assertFalse(any("$(" in item["payload"] for item in plan["payloads"]))

        callback = {"protocol": "dns", "full-id": "scan1-user-agent.oob.example.net", "remote_address": "192.0.2.10"}
        result = analyze_callbacks([callback, "noise"], plan)

        self.assertEqual(result["summary"]["matched"], 1)
        self.assertEqual(result["summary"]["finding_count"], 1)

        commands = build_interactsh_commands(server="oob.example.net", output_jsonl="events.jsonl")
        self.assertIn("interactsh-client", commands["start_command"])
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "events.jsonl")
            with open(path, "w") as f:
                f.write(json.dumps(callback) + "\n")
            self.assertEqual(len(load_callbacks_from_jsonl(path)), 1)

    def test_idor_candidates_and_comparison(self):
        urls = ["https://example.test/api/users/123/orders?account_id=456"]
        candidates = discover_id_candidates(urls)
        plan = build_idor_probe_plan(urls)

        self.assertGreaterEqual(len(candidates), 2)
        self.assertEqual(plan["candidate_count"], len(candidates))
        self.assertIn("124", variant_url(urls[0], candidates[0], "124"))

        comparison = compare_access_responses(
            200,
            '{"id":123,"email":"a@example.test","name":"A"}',
            200,
            '{"id":124,"email":"b@example.test","name":"B"}',
        )
        finding = finding_from_access_comparison(urls[0], comparison)

        self.assertEqual(comparison.verdict, "review_possible_idor")
        self.assertIsNotNone(finding)

    def test_browser_dom_analysis(self):
        html = """
        <button onclick="eval(location.hash)">Run</button>
        <script>
        const ws = new WebSocket(socketUrl);
        customElements.define('x-a', class extends HTMLElement {
          connectedCallback(){ this.attachShadow({mode:'open'}); }
        });
        </script>
        """
        analysis = analyze_dom_snapshot(html, source_url="https://example.test")
        findings = findings_from_dom_analysis(analysis)
        plan = build_browser_crawl_plan("https://example.test", screenshots=True)

        self.assertEqual(analysis["summary"]["dangerous_event_handlers"], 1)
        self.assertTrue(findings)
        self.assertEqual(plan["steps"][-1]["step"], "screenshot_critical_findings")

    def test_recon_classifies_assets(self):
        subs = generate_subdomain_candidates("example.test", words=["api", "admin"], include_permutations=False)
        crt = parse_crtsh_names([{"name_value": "*.api.example.test\noutside.test"}], "example.test")
        assets = classify_exposed_files([
            "https://example.test/.env",
            "https://example.test/about",
            "https://example.test/backup.zip",
        ])
        findings = recon_findings_from_assets(assets)
        plan = build_recon_plan("https://example.test")

        self.assertEqual(subs, ["admin.example.test", "api.example.test"])
        self.assertEqual(crt, ["api.example.test"])
        self.assertEqual(len(assets), 2)
        self.assertEqual(len(findings), 2)
        self.assertIn("port_review", plan)

    def test_vulnerability_chaining_and_cvss(self):
        findings = [
            make_finding("api-bola", "medium", "BOLA candidate", "user email PII exposed", "Fix authz"),
            make_finding("history", "low", "Historical endpoint", "/old/api", "Inventory"),
        ]
        chains = build_chains(findings)
        chain_report_findings = chain_findings(findings)
        cvss = estimate_cvss(findings[0], context={"pii_exposed": True})

        self.assertTrue(chains)
        self.assertTrue(chain_report_findings)
        self.assertGreaterEqual(cvss["score"], 6.0)

    def test_professional_report_exports(self):
        finding = make_finding(
            "api-bola",
            "high",
            "BOLA exposes account data",
            "GET /api/users/124 returned another account email",
            "Enforce object ownership checks",
            metadata={"affected": "GET /api/users/{id}"},
        )

        markdown = render_platform_report(finding, platform="hackerone")
        dashboard = render_dashboard_html([finding])
        jira = export_jira_json([finding])
        gh = export_github_issue_markdown([finding])

        self.assertIn("HackerOne Submission Draft", markdown)
        self.assertIn("Affected Asset", markdown)
        self.assertIn("filterSeverity", dashboard)
        self.assertEqual(len(jira["issues"]), 1)
        self.assertIn("APISec Findings", gh)

    def test_compliance_budget_rate_and_logging(self):
        compliance = check_safe_harbor(
            "https://api.example.test",
            [{"method": "POST", "url": "https://api.example.test/users"}],
            scope_domains=["example.test"],
            authorization_confirmed=True,
        )
        budget = BudgetTracker(10)
        state = budget.consume(8)
        rate = AdaptiveRateState(base_rate_limit=5)
        rate_state = rate.record_response(429, {"Retry-After": "2"})

        self.assertFalse(compliance["allowed"])
        self.assertTrue(state["warn_80_percent"])
        self.assertLess(rate_state["current_rate_limit"], 5)

        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "requests.jsonl")
            logger = StructuredRequestLogger(path)
            logger.append(RequestLogEntry("GET", "https://api.example.test", 200))
            self.assertTrue(os.path.exists(path))
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)

    def test_heuristics_reduce_noise_and_store_feedback(self):
        finding = make_finding("cors", "medium", "CORS review", "Access-Control-Allow-Origin missing", "Fix")
        duplicate = make_finding("cors", "medium", "CORS review", "Access-Control-Allow-Origin missing", "Fix")
        deduped = deduplicate_findings([finding, duplicate])
        context = validate_context(finding, context={"access_control_allow_origin": "https://app.example.test"})
        score = priority_score(finding)
        anomalies = detect_anomalies([
            ResponseMetric("https://example.test/a", 200, 100, 50),
            ResponseMetric("https://example.test/b", 200, 110, 60),
            ResponseMetric("https://example.test/c", 200, 5000, 900),
        ])

        self.assertEqual(len(deduped), 1)
        self.assertTrue(context["suppressed"])
        self.assertGreater(score, 0)
        self.assertTrue(anomalies)

        with tempfile.TemporaryDirectory() as td:
            store = FeedbackStore(os.path.join(td, "feedback.json"))
            store.mark(finding, "false_positive", notes="No wildcard origin")
            self.assertEqual(store.lookup(finding)["verdict"], "false_positive")

    def test_smart_fuzzing_plan_and_reflection_detection(self):
        plan = build_fuzzing_plan(
            "https://example.test",
            ["https://example.test/search?q=abc"],
            budget=20,
        )
        reflection = detect_reflection("<html>apisec</html>", "debug", "apisec")

        self.assertGreater(plan["probe_count"], 0)
        self.assertLessEqual(plan["probe_count"], 20)
        self.assertTrue(reflection["finding_candidate"])

    def test_advanced_plan_writes_reports(self):
        spec = _write_spec(self)
        with tempfile.TemporaryDirectory() as td:
            plan = build_advanced_plan(
                "https://example.test",
                openapi_spec=spec,
                canary_domain="oob.example.net",
                scope_domains=["example.test"],
                authorization_confirmed=True,
                budget=200,
            )
            json_out = os.path.join(td, "advanced.json")
            md_out = os.path.join(td, "advanced.md")
            write_advanced_json(plan, json_out)
            write_advanced_markdown(plan, md_out)

            self.assertGreater(plan["summary"]["api_findings"], 0)
            self.assertGreater(plan["summary"]["oob_payloads"], 0)
            self.assertTrue(os.path.exists(json_out))
            self.assertTrue(os.path.exists(md_out))


def _write_spec(testcase):
    fd, path = tempfile.mkstemp(suffix=".yaml")
    with os.fdopen(fd, "w") as f:
        f.write(textwrap.dedent("""
        openapi: 3.0.3
        info:
          title: Advanced
          version: "1"
        paths:
          /api/v1/users/{user_id}:
            parameters:
              - name: user_id
                in: path
                required: true
                schema: {type: string}
            get:
              security:
                - bearerAuth: []
              responses:
                "200": {description: ok}
        components:
          securitySchemes:
            bearerAuth:
              type: http
              scheme: bearer
        """))
    testcase.addCleanup(lambda: os.path.exists(path) and os.remove(path))
    return path


if __name__ == "__main__":
    unittest.main()

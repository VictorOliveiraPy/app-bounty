import asyncio
import unittest
from urllib.parse import parse_qs, urlparse

import requests

from apisec.audit import probe_reflected_parameters
from apisec.crawler import LightCrawler
from apisec.curl import generate_curl_command
from apisec.findings import make_finding
from apisec.js_analyzer import analyze_javascript, extract_endpoints, extract_secrets
from apisec.param_discovery import ParamDiscovery, findings_from_hints
from apisec.scope import ScopePolicy


class _FakeResult:
    def __init__(self, response=None, error=None):
        self.response = response
        self.error = error


class _FakeClient:
    def __init__(self, responses=None, reflect=False):
        self.responses = responses or {}
        self.reflect = reflect

    def request(self, method, url, **kwargs):
        if self.reflect:
            query = parse_qs(urlparse(url).query)
            body = " ".join(value for values in query.values() for value in values)
            return _FakeResult(_response(body, url=url))
        body = self.responses.get(url, self.responses.get("default", ""))
        return _FakeResult(_response(body, url=url))


def _response(body, *, url="https://example.test/", content_type="text/html"):
    response = requests.Response()
    response.status_code = 200
    response.url = url
    response.headers["content-type"] = content_type
    response._content = body.encode()
    return response


def _scope():
    return ScopePolicy(
        name="test",
        path="memory",
        authorized=True,
        allowed_hosts=["example.test"],
        request_budget={"web_scan": 100},
    )


class AuditModuleTests(unittest.TestCase):
    def test_light_crawler_extracts_links_forms_and_js(self):
        html = """
        <a href="/next?q=1">next</a>
        <script src="/static/app.js"></script>
        <form action="/search" method="post"><input name="q"><input type="hidden" name="user_id"></form>
        """
        crawler = LightCrawler(
            _FakeClient({"default": html}),
            _scope(),
            max_depth=1,
            max_urls=5,
            respect_robots_txt=False,
        )

        result = asyncio.run(crawler.crawl("https://example.test/"))

        self.assertIn("https://example.test/", result.urls)
        self.assertIn("https://example.test/next?q=1", result.urls)
        self.assertEqual(result.js_files, ["https://example.test/static/app.js"])
        self.assertEqual(len(result.forms), 2)
        self.assertTrue(any(hint.name == "user_id" for hint in result.parameter_hints))

    def test_js_extraction_finds_endpoints_and_redacts_secrets(self):
        content = """
        const api = "/api/v1/users";
        fetch("/graphql");
        const token = "super-secret-token-value";
        """

        endpoints = extract_endpoints(content, base_url="https://example.test/")
        secrets = extract_secrets(content)

        self.assertIn("https://example.test/graphql", endpoints)
        self.assertNotIn("https://example.test/api/v1/users", endpoints)
        self.assertTrue(any(secret["type"] == "named_secret" for secret in secrets))
        self.assertTrue(all("super-secret-token-value" not in secret["value"] for secret in secrets))

    def test_js_analysis_reports_source_to_sink_flow_only(self):
        code = """
        const id = "123";
        const debug = "debug";
        el.innerHTML = location.hash;
        """

        analysis, findings = asyncio.run(analyze_javascript(
            _FakeClient({"default": code}),
            "https://example.test/static/app.js",
            base_url="https://example.test/",
        ))

        self.assertEqual(len(analysis.flows), 1)
        self.assertTrue(any(finding.check == "javascript-flow" for finding in findings))
        self.assertFalse(any("JavaScript patterns require manual review" == finding.title for finding in findings))
        self.assertFalse(any(finding.check == "parameter-discovery" for finding in findings))

    def test_js_analysis_does_not_report_sink_without_source(self):
        code = "const safe = '<b>ok</b>'; el.innerHTML = safe;"

        analysis, findings = asyncio.run(analyze_javascript(
            _FakeClient({"default": code}),
            "https://example.test/static/app.js",
            base_url="https://example.test/",
        ))

        self.assertEqual(analysis.flows, [])
        self.assertFalse(any(finding.check == "javascript-flow" for finding in findings))

    def test_parameter_probe_reports_reflection_only(self):
        result, findings = asyncio.run(probe_reflected_parameters(
            _FakeClient(reflect=True),
            ["https://example.test/search?q=abc"],
            max_tests=3,
        ))

        self.assertEqual(result.tested, 1)
        self.assertEqual(len(result.reflected), 1)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].check, "parameters")
        self.assertEqual(findings[0].finding_type, "observation")
        self.assertIn("curl", findings[0].curl_command)

    def test_param_discovery_from_html_and_js_creates_observations(self):
        discovery = ParamDiscovery()
        hints = []
        hints.extend(discovery.extract_from_html(
            '<input type="hidden" name="user_id"><div data-return-url="/home"></div>',
            source="https://example.test/",
        ))
        hints.extend(discovery.extract_from_js(
            'const productId = 123; const redirect_url = "/done";',
            source="https://example.test/app.js",
        ))
        findings = findings_from_hints(hints)

        self.assertTrue(any(hint.category == "id_fields" for hint in hints))
        self.assertTrue(any(finding.check == "parameter-discovery" for finding in findings))
        self.assertTrue(all(finding.finding_type in {"observation", "information"} for finding in findings))

    def test_finding_type_defaults_and_curl_redaction(self):
        finding = make_finding(
            check="content",
            severity="high",
            title="Confirmed issue",
            evidence="x",
            recommendation="fix",
        )
        curl = generate_curl_command(
            "GET",
            "https://example.test/",
            headers={"Authorization": "Bearer secret", "Accept": "text/html"},
        )

        self.assertEqual(finding.finding_type, "vulnerability")
        self.assertIn("Authorization: <REDACTED>", curl)
        self.assertIn("Accept: text/html", curl)


if __name__ == "__main__":
    unittest.main()

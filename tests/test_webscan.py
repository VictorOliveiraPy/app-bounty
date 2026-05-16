import unittest

import requests

from apisec.webscan import (
    check_cache_headers,
    check_content,
    check_cors,
    check_cookies,
    check_csp_strength,
    check_hsts_strength,
    normalize_target,
)


class _FakeResult:
    def __init__(self, response=None, error=None):
        self.response = response
        self.error = error


class _FakeClient:
    def __init__(self, responses):
        self.responses = list(responses)

    def request(self, *args, **kwargs):
        if not self.responses:
            return _FakeResult(error="no response queued")
        return _FakeResult(response=self.responses.pop(0))


def _response(headers=None, url="https://example.test/"):
    r = requests.Response()
    r.status_code = 200
    r.url = url
    r.headers.update(headers or {})
    r._content = b""
    return r


class WebScanTests(unittest.TestCase):
    def test_normalize_target_prefers_https_then_http(self):
        self.assertEqual(
            normalize_target("example.com"),
            ["https://example.com/", "http://example.com/"],
        )

    def test_normalize_target_accepts_localhost_port(self):
        self.assertEqual(
            normalize_target("localhost:3000"),
            ["http://localhost:3000/", "https://localhost:3000/"],
        )

    def test_csp_permissive_is_chaining_not_exploitable_by_itself(self):
        findings = check_csp_strength("default-src *; script-src 'unsafe-inline' data:")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].category, "requires chaining")
        self.assertLess(findings[0].confidence_score, 0.8)

    def test_hsts_weak_max_age_is_low_severity(self):
        findings = check_hsts_strength("max-age=300")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "low")

    def test_no_set_cookie_is_not_a_finding(self):
        self.assertEqual(check_cookies(_response()), [])

    def test_static_html_without_cookie_does_not_trigger_cache_finding(self):
        r = _response({"Content-Type": "text/html; charset=utf-8"})
        self.assertEqual(check_cache_headers(r), [])

    def test_cors_wildcard_credentials_is_deduped_and_low(self):
        headers = {
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Credentials": "true",
        }
        findings = check_cors(_FakeClient([_response(headers), _response(headers)]),
                              "https://example.test/", timeout=1)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "low")

    def test_content_flags_secret_like_html_comments(self):
        r = _response({"Content-Type": "text/html"}, "https://example.test/")
        r._content = b"<!-- api_key=abc123456789 -->"
        findings = check_content(r)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].check, "content")

    def test_content_flags_password_form_over_http(self):
        r = _response({"Content-Type": "text/html"}, "http://example.test/login")
        r._content = b"<form><input type='password' name='password'></form>"
        findings = check_content(r)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "high")


if __name__ == "__main__":
    unittest.main()

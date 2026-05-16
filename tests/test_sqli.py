import unittest

import requests

from apisec.sqli import probe_sql_injection


class _FakeResult:
    def __init__(self, response=None, error=None):
        self.response = response
        self.error = error


class _FakeClient:
    def __init__(self, responses):
        self.responses = list(responses)
        self.requested = []

    def request(self, method, url, **kwargs):
        self.requested.append((method, url, kwargs))
        if not self.responses:
            return _FakeResult(error="no response queued")
        return _FakeResult(response=self.responses.pop(0))


def _response(body, status=200, url="https://example.test/search?q=1"):
    response = requests.Response()
    response.status_code = status
    response.url = url
    response.headers["Content-Type"] = "text/html"
    response._content = body.encode("utf-8")
    return response


class SqlInjectionProbeTests(unittest.TestCase):
    def test_error_signature_creates_high_confidence_finding(self):
        client = _FakeClient([
            _response("<html>normal search results</html>"),
            _response("You have an error in your SQL syntax near \"'\"", status=500),
        ])

        result, findings = probe_sql_injection(
            client,
            ["https://example.test/search?q=1"],
            max_tests=3,
        )

        self.assertEqual(result.tested, 1)
        self.assertEqual(len(result.observations), 1)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].check, "sqli")
        self.assertEqual(findings[0].severity, "high")
        self.assertIn("CWE-89", findings[0].cwe)

    def test_boolean_response_difference_creates_finding(self):
        baseline = "<html><main><h1>Product</h1><p>In stock now</p></main></html>"
        client = _FakeClient([
            _response(baseline),
            _response("<html><main><h1>Product</h1><p>In stock now</p></main></html>"),
            _response("<html><main><h1>Product</h1><p>In stock now</p></main></html>"),
            _response('{"error":"not found","code":404}', status=404),
        ])

        result, findings = probe_sql_injection(
            client,
            ["https://example.test/item?id=7"],
            max_tests=3,
        )

        self.assertEqual(result.tested, 3)
        self.assertEqual(len(result.observations), 1)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].title, "Boolean SQL injection behavior observed")
        self.assertIn("id=", findings[0].curl_command)

    def test_existing_baseline_sql_error_is_not_reported_again(self):
        body = "SQLSTATE[HY000] example documentation"
        client = _FakeClient([
            _response(body),
            _response(body),
        ])

        result, findings = probe_sql_injection(
            client,
            ["https://example.test/docs?q=sqlstate"],
            max_tests=1,
        )

        self.assertEqual(result.tested, 1)
        self.assertEqual(findings, [])
        self.assertEqual(result.observations, [])


if __name__ == "__main__":
    unittest.main()

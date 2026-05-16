import unittest

import requests

from apisec.auto_fuzz import run_auto_fuzz_fallback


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
        response = self.responses.pop(0)
        response.url = url
        return _FakeResult(response=response)


def _response(body, status=200, ctype="text/html"):
    response = requests.Response()
    response.status_code = status
    response.headers["Content-Type"] = ctype
    response._content = body.encode("utf-8")
    return response


class AutoFuzzFallbackTests(unittest.TestCase):
    def test_parameter_reflection_creates_review_finding(self):
        client = _FakeClient([
            _response("<html>normal</html>"),
            _response("<html>apisec_reflected id 1</html>"),
            _response("<html>normal</html>"),
        ])

        result, findings = run_auto_fuzz_fallback(
            client,
            "https://example.test/",
            ["https://example.test/search"],
            max_probes=2,
        )

        self.assertTrue(result.triggered)
        self.assertEqual(result.executed, 2)
        self.assertEqual(len(result.observations), 1)
        self.assertEqual(findings[0].check, "auto-fuzz")
        self.assertEqual(findings[0].finding_type, "observation")
        self.assertIn("id=1", findings[0].curl_command)

    def test_interesting_path_creates_low_severity_review_finding(self):
        responses = [_response("<html>home</html>")]
        responses.extend(_response("<html>home</html>") for _ in range(11))
        responses.extend(_response("missing", status=404) for _ in range(8))
        responses.append(_response('{"debug":true}', ctype="application/json"))
        client = _FakeClient(responses)

        result, findings = run_auto_fuzz_fallback(
            client,
            "https://example.test/",
            ["https://example.test/"],
            max_probes=44,
        )

        self.assertGreaterEqual(result.executed, 20)
        self.assertTrue(any(item.kind == "path-review" for item in result.observations))
        self.assertTrue(any(finding.title == "Auto fuzz found an interesting reachable path" for finding in findings))

    def test_zero_budget_executes_nothing(self):
        client = _FakeClient([])

        result, findings = run_auto_fuzz_fallback(
            client,
            "https://example.test/",
            ["https://example.test/"],
            max_probes=0,
        )

        self.assertEqual(result.planned, 0)
        self.assertEqual(result.executed, 0)
        self.assertEqual(findings, [])


if __name__ == "__main__":
    unittest.main()

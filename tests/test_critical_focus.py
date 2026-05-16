import unittest

import requests

from apisec.critical_focus import (
    analyze_critical_focus,
    attach_probe_results,
    run_critical_focus_probes,
)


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


def _response(body, status=200, ctype="application/json"):
    response = requests.Response()
    response.status_code = status
    response.headers["Content-Type"] = ctype
    response._content = body.encode("utf-8")
    return response


class CriticalFocusTests(unittest.TestCase):
    def test_classifies_critical_scenarios_from_urls(self):
        analysis = analyze_critical_focus(
            "https://example.test",
            [
                "https://example.test/api/search?q=bag&id=10",
                "https://example.test/api/admin/users",
                "https://example.test/api/collaborator/interactions?user_id=7",
                "https://example.test/api/ai/conversations/logs?session_id=abc",
                "https://example.test/api/dast/scanner/jobs",
            ],
        )

        self.assertIn("critical-sqli", analysis.scenario_counts)
        self.assertIn("auth-bypass", analysis.scenario_counts)
        self.assertIn("collaborator-interactions", analysis.scenario_counts)
        self.assertIn("ai-interaction-logs", analysis.scenario_counts)
        self.assertIn("dast-rce-surface", analysis.scenario_counts)
        self.assertTrue(any(finding.check == "critical-auth-bypass" for finding in analysis.findings))

    def test_anonymous_exposure_probe_creates_critical_signal(self):
        analysis = analyze_critical_focus(
            "https://example.test",
            ["https://example.test/api/ai/conversations/logs?session_id=abc"],
        )
        client = _FakeClient([
            _response('{"prompt":"hello","completion":"world","conversation":"abc","user":"u1"}'),
        ])

        observations, findings, executed, errors = run_critical_focus_probes(
            client,
            analysis,
            max_probes=1,
        )
        analysis = attach_probe_results(analysis, observations, findings, executed, errors)

        self.assertEqual(analysis.executed_probes, 1)
        self.assertEqual(len(analysis.observations), 1)
        self.assertEqual(errors, [])
        self.assertTrue(any(finding.severity == "critical" for finding in analysis.findings))
        self.assertIn("curl", analysis.observations[0].curl_command)

    def test_state_changing_openapi_endpoint_is_planned_not_executed(self):
        inventory = {
            "operations": [{
                "method": "POST",
                "path": "/api/dast/scanner/jobs/start",
                "request_fields": {"application/json": ["target", "template"]},
            }],
        }
        analysis = analyze_critical_focus("https://example.test", [], inventory=inventory)

        self.assertEqual(len(analysis.candidates), 1)
        self.assertFalse(analysis.candidates[0].safe_get_probe)
        self.assertTrue(analysis.safe_probe_plan)


if __name__ == "__main__":
    unittest.main()

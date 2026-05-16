import base64
import json
import time
import unittest

from apisec.api_focus import analyze_api_focus


class ApiFocusTests(unittest.TestCase):
    def test_classifies_real_endpoint_categories_from_urls(self):
        analysis = analyze_api_focus(
            "https://example.test",
            [
                "https://example.test/api/users/123",
                "https://example.test/oauth/authorize?client_id=abc&redirect_uri=https://app.example.test/cb",
                "https://example.test/api/password/reset",
                "https://example.test/api/upload/avatar",
                "https://example.test/api/coupon/redeem?id=7",
                "https://example.test/api/admin/users?role=user",
                "https://example.test/api/search?q=bag&id=10",
            ],
        )

        counts = analysis.category_counts
        self.assertGreaterEqual(counts["idor"], 2)
        self.assertGreaterEqual(counts["oauth"], 1)
        self.assertGreaterEqual(counts["reset-password"], 1)
        self.assertGreaterEqual(counts["upload"], 1)
        self.assertGreaterEqual(counts["race-condition"], 1)
        self.assertGreaterEqual(counts["privilege-escalation"], 1)
        self.assertGreaterEqual(counts["sqli"], 1)
        self.assertTrue(any(probe.category == "idor" for probe in analysis.safe_probes))
        self.assertTrue(any(finding.check == "api-privilege-escalation" for finding in analysis.findings))

    def test_classifies_openapi_authenticated_jwt_upload_and_privilege(self):
        inventory = {
            "operations": [{
                "method": "PATCH",
                "path": "/api/v2/users/{user_id}/avatar",
                "auth_required": True,
                "security": [{"bearerAuth": []}],
                "request_content_types": ["multipart/form-data"],
                "request_fields": {
                    "multipart/form-data": ["file", "role", "tenant_id"],
                },
            }],
        }

        analysis = analyze_api_focus("https://api.example.test", [], inventory=inventory)

        self.assertEqual(len(analysis.endpoints), 1)
        self.assertIn("authenticated", analysis.category_counts)
        self.assertIn("jwt", analysis.category_counts)
        self.assertIn("upload", analysis.category_counts)
        self.assertIn("privilege-escalation", analysis.category_counts)
        self.assertTrue(any(probe.category == "upload" for probe in analysis.safe_probes))

    def test_jwt_review_is_offline_and_redacted(self):
        now = int(time.time())
        token = _unsigned_jwt({"alg": "none"}, {"sub": "123", "iat": now})

        analysis = analyze_api_focus("https://example.test", [], jwt_token=token)

        self.assertEqual(analysis.jwt["alg"], "none")
        self.assertNotIn(token, json.dumps(analysis.to_dict()))
        self.assertTrue(any(finding.check == "jwt" for finding in analysis.findings))


def _b64(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _unsigned_jwt(header: dict, payload: dict) -> str:
    first = _b64(json.dumps(header, separators=(",", ":")).encode())
    second = _b64(json.dumps(payload, separators=(",", ":")).encode())
    return f"{first}.{second}."


if __name__ == "__main__":
    unittest.main()

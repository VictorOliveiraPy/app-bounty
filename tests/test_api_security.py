import base64
import hashlib
import hmac
import json
import os
import tempfile
import textwrap
import time
import unittest

from apisec.api_security import analyze_api_security, analyze_jwt


class ApiSecurityTests(unittest.TestCase):
    def write_spec(self, body: str) -> str:
        fd, path = tempfile.mkstemp(suffix=".yaml")
        with os.fdopen(fd, "w") as f:
            f.write(textwrap.dedent(body))
        self.addCleanup(lambda: os.path.exists(path) and os.remove(path))
        return path

    def test_api_security_flags_high_value_review_candidates(self):
        path = self.write_spec("""
        openapi: 3.0.3
        info:
          title: Demo API
          version: "1"
        security:
          - bearerAuth: []
        paths:
          /api/v1/users/{user_id}:
            parameters:
              - name: user_id
                in: path
                required: true
                schema: {type: string}
              - name: X-Forwarded-For
                in: header
                schema: {type: string}
              - name: X-HTTP-Method-Override
                in: header
                schema: {type: string}
            patch:
              operationId: updateUser
              requestBody:
                content:
                  application/json:
                    schema:
                      type: object
                      properties:
                        display_name: {type: string}
                        is_admin: {type: boolean}
                        owner_id: {type: string}
                  application/xml:
                    schema:
                      type: object
                      properties:
                        display_name: {type: string}
              responses:
                "200": {description: ok}
          /graphql:
            post:
              security: []
              requestBody:
                content:
                  application/json:
                    schema:
                      type: object
                      properties:
                        query: {type: string}
              responses:
                "200": {description: ok}
          /internal/admin/users:
            get:
              security: []
              responses:
                "200": {description: ok}
        components:
          securitySchemes:
            bearerAuth:
              type: http
              scheme: bearer
        """)

        result = analyze_api_security(path)
        checks = {finding["check"] for finding in result["findings"]}
        titles = {finding["title"] for finding in result["findings"]}

        self.assertIn("api-bola", checks)
        self.assertIn("api-mass-assignment", checks)
        self.assertIn("api-content-type", checks)
        self.assertIn("api-rate-limit-bypass", checks)
        self.assertIn("api-method-override", checks)
        self.assertIn("api-graphql", checks)
        self.assertIn("api-versioning", checks)
        self.assertIn("Admin or internal-looking API route requires access-control review", titles)
        self.assertGreaterEqual(result["summary"]["safe_probe_count"], 3)
        self.assertGreaterEqual(result["summary"]["severity_counts"]["medium"], 5)

    def test_api_security_writes_reports(self):
        path = self.write_spec("""
        swagger: "2.0"
        info: {title: Legacy, version: "1"}
        host: api.example.test
        schemes: [https]
        paths:
          /v1/orders/{id}:
            get:
              parameters:
                - {name: id, in: path, required: true, type: string}
              responses:
                "200": {description: ok}
        """)

        with tempfile.TemporaryDirectory() as td:
            json_out = os.path.join(td, "api_security.json")
            md_out = os.path.join(td, "api_security.md")
            result = analyze_api_security(path, json_out=json_out, md_out=md_out)

            self.assertTrue(os.path.exists(json_out))
            self.assertTrue(os.path.exists(md_out))
            self.assertEqual(os.stat(json_out).st_mode & 0o777, 0o600)
            self.assertEqual(result["summary"]["operation_count"], 1)

    def test_jwt_weak_hmac_secret_and_long_lifetime(self):
        now = int(time.time())
        token = _jwt({"alg": "HS256", "typ": "JWT"}, {
            "sub": "123",
            "iat": now,
            "exp": now + (60 * 60 * 24 * 30),
        }, "secret")

        result = analyze_jwt(token)
        titles = {finding.title for finding in result["findings"]}

        self.assertEqual(result["alg"], "HS256")
        self.assertEqual(result["weak_secret_matched"], "secret")
        self.assertIn("JWT HMAC signature validates with a weak secret", titles)
        self.assertIn("JWT lifetime is long", titles)

    def test_jwt_none_and_missing_exp(self):
        token = _unsigned_jwt({"alg": "none"}, {"sub": "123"})
        result = analyze_jwt(token)
        titles = {finding.title for finding in result["findings"]}

        self.assertIn("JWT uses none algorithm", titles)
        self.assertIn("JWT has no expiration claim", titles)


def _b64(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _jwt(header: dict, payload: dict, secret: str) -> str:
    first = _b64(json.dumps(header, separators=(",", ":")).encode())
    second = _b64(json.dumps(payload, separators=(",", ":")).encode())
    signing_input = f"{first}.{second}".encode("ascii")
    signature = hmac.new(secret.encode(), signing_input, hashlib.sha256).digest()
    return f"{first}.{second}.{_b64(signature)}"


def _unsigned_jwt(header: dict, payload: dict) -> str:
    first = _b64(json.dumps(header, separators=(",", ":")).encode())
    second = _b64(json.dumps(payload, separators=(",", ":")).encode())
    return f"{first}.{second}."


if __name__ == "__main__":
    unittest.main()

import os
import tempfile
import textwrap
import unittest

from apisec.openapi import import_openapi


class OpenApiImportTests(unittest.TestCase):
    def write_spec(self, body: str) -> str:
        fd, path = tempfile.mkstemp(suffix=".yaml")
        with os.fdopen(fd, "w") as f:
            f.write(textwrap.dedent(body))
        self.addCleanup(lambda: os.path.exists(path) and os.remove(path))
        return path

    def test_import_flags_passive_review_risks(self):
        path = self.write_spec("""
        openapi: 3.0.3
        info:
          title: Demo API
          version: "1.0"
        security:
          - bearerAuth: []
        paths:
          /users/{user_id}:
            parameters:
              - name: user_id
                in: path
                required: true
                schema:
                  type: string
            get:
              operationId: getUser
              responses:
                "200":
                  description: ok
                "401":
                  description: auth required
          /admin/users:
            post:
              operationId: createAdminUser
              tags: [admin]
              security: []
              requestBody:
                content:
                  application/json:
                    schema:
                      type: object
                      properties:
                        email:
                          type: string
                        is_admin:
                          type: boolean
              responses:
                "201":
                  description: created
        components:
          securitySchemes:
            bearerAuth:
              type: http
              scheme: bearer
        """)

        with tempfile.TemporaryDirectory() as td:
            json_out = os.path.join(td, "inventory.json")
            md_out = os.path.join(td, "inventory.md")
            inventory = import_openapi(path, json_out=json_out, md_out=md_out)

            self.assertEqual(inventory["summary"]["operation_count"], 2)
            self.assertEqual(inventory["summary"]["public_operation_count"], 1)
            self.assertEqual(inventory["summary"]["risk_note_counts"]["high"], 1)
            self.assertGreaterEqual(inventory["summary"]["risk_note_counts"]["medium"], 3)
            post = next(op for op in inventory["operations"] if op["method"] == "POST")
            self.assertFalse(post["auth_required"])
            self.assertIn("is_admin", post["request_fields"]["application/json"])
            self.assertTrue(os.path.exists(json_out))
            self.assertTrue(os.path.exists(md_out))
            self.assertEqual(os.stat(json_out).st_mode & 0o777, 0o600)

    def test_swagger_body_parameters_are_imported_passively(self):
        path = self.write_spec("""
        swagger: "2.0"
        info:
          title: Legacy API
          version: "1"
        host: api.example.test
        schemes: [https]
        consumes: [application/json]
        paths:
          /widgets/{id}:
            put:
              security:
                - apiKey: []
              parameters:
                - name: id
                  in: path
                  required: true
                  type: string
                - name: body
                  in: body
                  schema:
                    type: object
                    properties:
                      name:
                        type: string
                      owner_id:
                        type: string
              responses:
                "200":
                  description: ok
        securityDefinitions:
          apiKey:
            type: apiKey
            in: header
            name: Authorization
        """)

        inventory = import_openapi(path)
        op = inventory["operations"][0]

        self.assertEqual(op["method"], "PUT")
        self.assertTrue(op["auth_required"])
        self.assertEqual(op["parameter_counts"]["path"], 1)
        self.assertIn("application/json", op["request_content_types"])
        self.assertIn("owner_id", op["request_fields"]["application/json"])


if __name__ == "__main__":
    unittest.main()

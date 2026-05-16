import os
import tempfile
import textwrap
import unittest

from apisec.exceptions import BudgetExceeded, ScopeViolation
from apisec.scope import load_scope


class ScopeTests(unittest.TestCase):
    def write_scope(self, body: str) -> str:
        fd, path = tempfile.mkstemp(suffix=".yaml")
        with os.fdopen(fd, "w") as f:
            f.write(textwrap.dedent(body))
        self.addCleanup(lambda: os.path.exists(path) and os.remove(path))
        return path

    def test_scope_allows_exact_and_wildcard_hosts(self):
        path = self.write_scope("""
        name: test
        authorized: true
        allowed_hosts:
          - example.com
          - "*.example.org"
        request_budget:
          web_scan: 2
        """)
        scope = load_scope(path)
        scope.check_request("https://example.com/", "web_scan")
        scope.check_request("https://api.example.org/v1", "web_scan")
        with self.assertRaises(BudgetExceeded):
            scope.check_request("https://example.com/again", "web_scan")

    def test_scope_blocks_out_of_scope_host(self):
        path = self.write_scope("""
        name: test
        authorized: true
        allowed_hosts:
          - example.com
        """)
        scope = load_scope(path)
        with self.assertRaises(ScopeViolation):
            scope.check_request("https://other.example/", "web_scan")

    def test_scope_blocks_forbidden_path_prefix(self):
        path = self.write_scope("""
        name: test
        authorized: true
        allowed_hosts:
          - example.com
        forbidden_paths:
          - /admin
        """)
        scope = load_scope(path)
        with self.assertRaises(ScopeViolation):
            scope.check_request("https://example.com/admin/users", "web_scan")

    def test_authorized_true_is_required(self):
        path = self.write_scope("""
        name: test
        authorized: false
        allowed_hosts:
          - example.com
        """)
        with self.assertRaises(ScopeViolation):
            load_scope(path)


if __name__ == "__main__":
    unittest.main()

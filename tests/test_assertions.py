import unittest

from apisec.assertions import sensitive_fields_absent, status_in


class AssertionTests(unittest.TestCase):
    def test_status_success_is_candidate_finding(self):
        result = status_in([403, 404])(200, {}, {"severity": "high"})
        self.assertFalse(result.passed)
        self.assertIsNotNone(result.finding)
        self.assertEqual(result.finding.category, "exploitable vulnerability")

    def test_sensitive_fields_absent_flags_property_level_issue(self):
        result = sensitive_fields_absent(["email"])(200, {"email": "a@example.com"}, {})
        self.assertFalse(result.passed)
        self.assertIsNotNone(result.finding)
        self.assertIn("CWE-200", result.finding.cwe)


if __name__ == "__main__":
    unittest.main()

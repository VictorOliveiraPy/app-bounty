import unittest

from apisec.findings import (
    CATEGORY_CHAINING,
    CATEGORY_EXPLOITABLE,
    CATEGORY_HARDENING,
    CONFIDENCE_HIGH,
    CONFIDENCE_LOW,
    EXPLOITABILITY_CONDITIONAL,
    EXPLOITABILITY_PRACTICAL,
    FINDING_TYPE_OBSERVATION,
    make_finding,
)
from apisec.rigor import is_strict_finding, split_findings_for_rigor


class RigorTests(unittest.TestCase):
    def test_strict_accepts_confirmed_direct_evidence(self):
        finding = make_finding(
            check="cors",
            severity="high",
            title="CORS reflects arbitrary origin with credentials",
            evidence="Access-Control-Allow-Origin='https://evil.example'",
            recommendation="Use an allowlist",
            category=CATEGORY_EXPLOITABLE,
            confidence=CONFIDENCE_HIGH,
            confidence_score=0.9,
            exploitability=EXPLOITABILITY_PRACTICAL,
        )

        self.assertTrue(is_strict_finding(finding))

    def test_strict_rejects_review_leads(self):
        finding = make_finding(
            check="parameters",
            severity="low",
            title="Query parameter value is reflected in response",
            evidence="q reflected",
            recommendation="Review output encoding",
            category=CATEGORY_CHAINING,
            confidence=CONFIDENCE_LOW,
            confidence_score=0.4,
            exploitability=EXPLOITABILITY_CONDITIONAL,
            finding_type=FINDING_TYPE_OBSERVATION,
        )

        self.assertFalse(is_strict_finding(finding))

    def test_confirmed_only_reports_strict_and_preserves_review_queue(self):
        strict = make_finding(
            check="content",
            severity="high",
            title="Password input is served over HTTP",
            evidence="1 password input observed",
            recommendation="Use HTTPS",
            category=CATEGORY_EXPLOITABLE,
            confidence=CONFIDENCE_HIGH,
            confidence_score=0.9,
            exploitability=EXPLOITABILITY_PRACTICAL,
        )
        review = make_finding(
            check="headers",
            severity="low",
            title="Missing Content-Security-Policy",
            evidence="header missing",
            recommendation="Add CSP",
            category=CATEGORY_HARDENING,
            confidence=CONFIDENCE_HIGH,
            confidence_score=0.85,
        )

        split = split_findings_for_rigor([review, strict], confirmed_only=True)

        self.assertEqual(split.reported, [strict])
        self.assertEqual(split.strict, [strict])
        self.assertEqual(split.review, [review])

    def test_strict_accepts_high_confidence_javascript_flow(self):
        finding = make_finding(
            check="javascript-flow",
            severity="medium",
            title="Potential DOM XSS data flow",
            evidence="location.hash flows to innerHTML",
            recommendation="Use textContent",
            category=CATEGORY_CHAINING,
            confidence=CONFIDENCE_HIGH,
            confidence_score=0.85,
            exploitability=EXPLOITABILITY_CONDITIONAL,
            metadata={"flow": {"confidence": "high", "vulnerability_type": "dom_xss"}},
        )

        self.assertTrue(is_strict_finding(finding))


if __name__ == "__main__":
    unittest.main()

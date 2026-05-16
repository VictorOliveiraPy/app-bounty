"""BAC-08: GET another user's profile — looking for PII leak in the body.

The 200 status is normal here. The bug is presence of `primary_email` or
other private fields belonging to user B in a response served to user A.
"""
from typing import Any, Optional

from apisec.plugins.base import TestSpec


SENSITIVE_FIELDS = ("primary_email", "first_line", "second_line",
                    "user_email", "email_address")


def check_pii(status: int, body: Optional[Any]) -> Optional[str]:
    if not isinstance(body, dict):
        return None
    leaked = [f for f in SENSITIVE_FIELDS
              if body.get(f) not in (None, "", [])]
    if leaked:
        return f"Sensitive field(s) present in response: {leaked}"
    return None


SPEC = TestSpec(
    test_id           = "BAC-08",
    name              = "GET another user's profile (PII via fields)",
    hypothesis        = "primary_email of B must NOT appear when A queries B's "
                        "profile.",
    owasp_category    = "API3:2023 Property-Level Auth / Excessive Data Exposure",
    cwe               = ["CWE-200", "CWE-213", "CWE-359"],
    owasp             = ["OWASP API3:2023 Broken Object Property Level Authorization"],
    bugcrowd_vrt      = "Sensitive Data Exposure",
    severity_guess    = "P2-P3",
    method            = "GET",
    path_template     = "/users/{B.user_id}",
    expected_statuses = [200],    # 200 is normal; the bug is in the body
    sensitive_fields  = list(SENSITIVE_FIELDS),
    token_label       = "A",
    target_account    = "B",
    custom_assessor   = check_pii,
    extra_warning     = "Even with HTTP 200, inspect the body: presence of "
                        "primary_email or address means BUG, not normal.",
)

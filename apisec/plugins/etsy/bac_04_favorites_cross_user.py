"""BAC-04: GET private favorites of another user."""
from apisec.plugins.base import TestSpec

SPEC = TestSpec(
    test_id           = "BAC-04",
    name              = "GET private favorites of another user",
    hypothesis        = "B's private favorites list must not be readable by A.",
    owasp_category    = "API1:2023 BOLA",
    cwe               = ["CWE-639", "CWE-200"],
    owasp             = ["OWASP API1:2023 Broken Object Level Authorization"],
    bugcrowd_vrt      = "Privacy Settings Bypass",
    severity_guess    = "P3-P4",
    method            = "GET",
    path_template     = "/users/{B.user_id}/favorites/listings",
    expected_statuses = [403, 404],
    token_label       = "A",
    target_account    = "B",
    extra_warning     = "Confirm B's favorites are set to PRIVATE in account "
                        "settings before going live, or the test is invalid.",
)

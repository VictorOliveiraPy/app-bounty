"""BAC-07: DELETE a listing in another shop. DESTRUCTIVE.

Requires --i-confirm-destructive together with --live to actually send.
"""
from apisec.plugins.base import TestSpec

SPEC = TestSpec(
    test_id           = "BAC-07",
    name              = "DELETE listing of another shop (DESTRUCTIVE)",
    hypothesis        = "A's token MUST NOT delete a listing owned by B.",
    owasp_category    = "API5:2023 BFLA destructive",
    cwe               = ["CWE-639", "CWE-862"],
    owasp             = ["OWASP API1:2023 Broken Object Level Authorization",
                         "OWASP API5:2023 Broken Function Level Authorization"],
    bugcrowd_vrt      = "Broken Access Control",
    severity_guess    = "P1",
    method            = "DELETE",
    # Aim at the DRAFT listing in B's shop — created specifically for this test.
    path_template     = "/listings/{B.listing_ids_draft[0]}",
    expected_statuses = [403, 404],
    token_label       = "A",
    target_account    = "B",
    destructive       = True,
    extra_warning     = "Target must be a DRAFT listing in YOUR OWN account B, "
                        "created specifically for this test.",
)

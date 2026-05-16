"""BAC-03: PATCH a listing in another seller's shop."""
from apisec.plugins.base import TestSpec

SPEC = TestSpec(
    test_id           = "BAC-03",
    name              = "PATCH listing of another shop (cross-shop write)",
    hypothesis        = "A's token must not edit a listing owned by B.",
    owasp_category    = "API1 BOLA + API5 BFLA",
    cwe               = ["CWE-639", "CWE-862"],
    owasp             = ["OWASP API1:2023 Broken Object Level Authorization",
                         "OWASP API5:2023 Broken Function Level Authorization"],
    bugcrowd_vrt      = "Broken Access Control",
    severity_guess    = "P1",
    method            = "PATCH",
    path_template     = "/listings/{B.listing_ids_active[0]}",
    body              = {"title": "BAC-03-test-do-not-publish"},
    expected_statuses = [403, 404],
    token_label       = "A",
    target_account    = "B",
    extra_warning     = "If the write succeeds, revert the title in shop B "
                        "manually before continuing tests.",
)

"""BAC-01: GET draft listing of another seller's shop.

Drafts are private to the owning seller. A's token must not list/read B's drafts.
"""
from apisec.plugins.base import TestSpec

SPEC = TestSpec(
    test_id           = "BAC-01",
    name              = "GET draft listings of another shop (cross-shop)",
    hypothesis        = "Private drafts must not leak across shop boundaries.",
    owasp_category    = "API1:2023 BOLA",
    cwe               = ["CWE-639", "CWE-862"],
    owasp             = ["OWASP API1:2023 Broken Object Level Authorization"],
    bugcrowd_vrt      = "Broken Access Control",
    severity_guess    = "P2",
    method            = "GET",
    path_template     = "/shops/{B.shop_id}/listings/draft",
    expected_statuses = [403, 404],
    token_label       = "A",
    target_account    = "B",
)

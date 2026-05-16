"""BAC-06: GET shop listings with ?state=draft (BAC-01 variant via query string)."""
from apisec.plugins.base import TestSpec

SPEC = TestSpec(
    test_id           = "BAC-06",
    name              = "GET shop listings filtered ?state=draft",
    hypothesis        = "Listings filtered by state=draft must also enforce "
                        "shop ownership.",
    owasp_category    = "API1:2023 BOLA",
    cwe               = ["CWE-639", "CWE-862"],
    owasp             = ["OWASP API1:2023 Broken Object Level Authorization"],
    bugcrowd_vrt      = "Broken Access Control",
    severity_guess    = "P2",
    max_collection_size = 10,
    method            = "GET",
    path_template     = "/shops/{B.shop_id}/listings?state=draft&limit=10",
    expected_statuses = [403, 404],
    token_label       = "A",
    target_account    = "B",
)

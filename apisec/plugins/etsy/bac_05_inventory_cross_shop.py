"""BAC-05: PUT inventory on a listing in another shop (price manipulation)."""
from apisec.plugins.base import TestSpec

SPEC = TestSpec(
    test_id           = "BAC-05",
    name              = "PUT inventory of a listing in another shop",
    hypothesis        = "A's token must not alter inventory in B's shop.",
    owasp_category    = "API1 BOLA + API5 BFLA",
    cwe               = ["CWE-639", "CWE-862", "CWE-915"],
    owasp             = ["OWASP API1:2023 Broken Object Level Authorization",
                         "OWASP API5:2023 Broken Function Level Authorization"],
    bugcrowd_vrt      = "Broken Access Control",
    severity_guess    = "P1",
    forbidden_request_fields = ["products"],
    method            = "PUT",
    path_template     = "/listings/{B.listing_ids_active[0]}/inventory",
    body              = {
        "products": [{
            "sku":             "BAC-05-test",
            "property_values": [],
            "offerings": [{
                "price":      {"amount": 1, "divisor": 100,
                               "currency_code": "USD"},
                "quantity":   1,
                "is_enabled": True,
            }],
        }],
    },
    expected_statuses = [403, 404],
    token_label       = "A",
    target_account    = "B",
    extra_warning     = "If write succeeds, revert inventory in shop B "
                        "manually before continuing.",
)

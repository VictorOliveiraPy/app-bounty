"""BAC-02: GET receipt of another shop. Receipts contain buyer PII."""
from apisec.plugins.base import TestSpec

SPEC = TestSpec(
    test_id           = "BAC-02",
    name              = "GET receipt of another shop (PII cross-shop)",
    hypothesis        = "A's token must not read B's receipts.",
    owasp_category    = "API1:2023 BOLA + PII",
    cwe               = ["CWE-639", "CWE-200"],
    owasp             = ["OWASP API1:2023 Broken Object Level Authorization",
                         "OWASP API3:2023 Broken Object Property Level Authorization"],
    bugcrowd_vrt      = "Sensitive Data Exposure",
    severity_guess    = "P1",
    sensitive_fields  = ["buyer_email", "email", "first_line", "second_line",
                         "city", "zip", "formatted_address"],
    method            = "GET",
    path_template     = "/shops/{B.shop_id}/receipts/{B.receipt_ids[0]}",
    expected_statuses = [403, 404],
    token_label       = "A",
    target_account    = "B",
    extra_warning     = "If 200, redact buyer_email / address before attaching "
                        "the body to a report.",
)

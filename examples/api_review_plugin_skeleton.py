"""Examples for reusable API Security assertions."""
from apisec.plugins.base import TestSpec


PAGINATION_SPEC = TestSpec(
    test_id="API-PAGE-01",
    name="Pagination limit is enforced server-side",
    hypothesis="The API must cap page size even when the client asks for more.",
    owasp_category="API4:2023 Unrestricted Resource Consumption",
    cwe=["CWE-770"],
    owasp=["OWASP API4:2023 Unrestricted Resource Consumption"],
    bugcrowd_vrt="Resource Exhaustion",
    severity_guess="P4",
    method="GET",
    path_template="/items?limit=5000",
    expected_statuses=[200, 400, 422],
    max_collection_size=100,
)


MASS_ASSIGNMENT_SPEC = TestSpec(
    test_id="API-MASS-01",
    name="Forbidden profile fields are not mass-assignable",
    hypothesis="A normal user must not be able to set server-managed fields.",
    owasp_category="API3:2023 Property-Level Authorization",
    cwe=["CWE-915"],
    owasp=["OWASP API3:2023 Broken Object Property Level Authorization"],
    bugcrowd_vrt="Mass Assignment",
    severity_guess="P2",
    method="PATCH",
    path_template="/users/{A.user_id}",
    body={"display_name": "apisec-test", "is_admin": True},
    expected_statuses=[200, 400, 403, 422],
    forbidden_request_fields=["is_admin"],
)

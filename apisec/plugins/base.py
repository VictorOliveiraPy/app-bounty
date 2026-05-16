"""TestSpec — the declarative shape every plugin exports.

A plugin file is just a module that defines a module-level `SPEC` of this
type. The runner does the rest. No subclassing required.
"""
from dataclasses import dataclass, field
from typing import Any, Callable, Literal, Optional


@dataclass
class TestSpec:
    test_id:           str                 # short stable id (e.g. "BAC-01")
    name:              str
    hypothesis:        str
    owasp_category:    str
    severity_guess:    str                 # "P1" / "P2" / ...

    method:            str                 # "GET" / "POST" / ...
    path_template:     str                 # "/shops/{B.shop_id}/listings/draft"
    expected_statuses: list[int] = field(default_factory=lambda: [403, 404])

    body:              Optional[dict]      = None
    protocol:          Literal["rest", "graphql"] = "rest"
    graphql_query:     Optional[str]       = None
    graphql_variables: Optional[dict]      = None

    token_label:       str = "A"           # which account's token to use
    target_account:    str = "B"           # whose resource is being touched

    destructive:       bool = False
    extra_warning:     Optional[str] = None

    # Reporting and classification metadata. Conservative defaults keep
    # dry-runs useful without claiming exploitability.
    cwe:                list[str] = field(default_factory=list)
    owasp:              list[str] = field(default_factory=list)
    bugcrowd_vrt:       Optional[str] = None
    finding_category:   str = "requires chaining"
    confidence_hint:    str = "medium"
    exploitability:     str = "conditional"
    remediation:        str = "Enforce authorization and data minimization server-side."
    reproducibility:    str = "Run dry-run first, then manually reproduce with fresh tokens."
    profile_tags:       list[str] = field(default_factory=lambda: ["api-bac"])

    # Reusable assertions for common API Security classes.
    sensitive_fields:         list[str] = field(default_factory=list)
    max_collection_size:      Optional[int] = None
    forbidden_request_fields: list[str] = field(default_factory=list)
    observe_rate_limit:       bool = False

    # Optional callable: (status_code, parsed_json) -> Optional[str].
    # Return a string describing the bug if the BODY indicates one,
    # even when status code looks normal. Used by BAC-08 (PII leak in 200).
    custom_assessor:   Optional[Callable[[int, Any], Optional[str]]] = None

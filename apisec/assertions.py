"""Reusable assertions for API/BAC plugins.

Assertions are intentionally simple and composable. They return structured
results rather than throwing by default, so runners can log inconclusive cases
without losing evidence.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Optional

from apisec.findings import (
    CATEGORY_EXPLOITABLE,
    CATEGORY_HARDENING,
    CONFIDENCE_HIGH,
    EXPLOITABILITY_PRACTICAL,
    Finding,
    make_finding,
)
from apisec.taxonomy import API_MAPPINGS


@dataclass
class AssertionResult:
    name: str
    passed: bool
    note: str
    finding: Optional[Finding] = None
    metadata: dict[str, Any] = field(default_factory=dict)


AssertionCallable = Callable[[int, Any, dict[str, Any]], AssertionResult]


def status_in(expected: Iterable[int]) -> AssertionCallable:
    expected_set = set(expected)

    def _assert(status: int, body: Any, context: dict[str, Any]) -> AssertionResult:
        if status in expected_set:
            return AssertionResult("status_in", True, f"HTTP {status} in {sorted(expected_set)}")
        if status in {200, 201, 204}:
            mapping = API_MAPPINGS["bola"]
            finding = make_finding(
                check="api-authorization",
                severity=context.get("severity", "high"),
                title="Unexpected successful response",
                evidence=f"Expected one of {sorted(expected_set)}, observed HTTP {status}.",
                recommendation="Verify object/function authorization on the server side.",
                category=CATEGORY_EXPLOITABLE,
                confidence=CONFIDENCE_HIGH,
                confidence_score=0.85,
                exploitability=EXPLOITABILITY_PRACTICAL,
                cwe=mapping["cwe"],
                owasp=mapping["owasp"],
                bugcrowd_vrt=mapping["vrt"],
            )
            return AssertionResult("status_in", False, "unexpected success", finding)
        return AssertionResult("status_in", False, f"Unexpected HTTP {status}")

    return _assert


def sensitive_fields_absent(fields: Iterable[str]) -> AssertionCallable:
    fields_set = set(fields)

    def _assert(status: int, body: Any, context: dict[str, Any]) -> AssertionResult:
        if not isinstance(body, dict):
            return AssertionResult("sensitive_fields_absent", True,
                                   "Body is not an object; no fields inspected")
        leaked = sorted(f for f in fields_set if body.get(f) not in (None, "", []))
        if not leaked:
            return AssertionResult("sensitive_fields_absent", True,
                                   "Sensitive fields absent")
        mapping = API_MAPPINGS["property_level"]
        finding = make_finding(
            check="property-level-authorization",
            severity=context.get("severity", "medium"),
            title="Sensitive fields present in response",
            evidence=f"Observed fields: {leaked}",
            recommendation="Filter response fields by caller authorization and OAuth scope.",
            category=CATEGORY_EXPLOITABLE,
            confidence=CONFIDENCE_HIGH,
            confidence_score=0.9,
            exploitability=EXPLOITABILITY_PRACTICAL,
            cwe=mapping["cwe"],
            owasp=mapping["owasp"],
            bugcrowd_vrt=mapping["vrt"],
        )
        return AssertionResult("sensitive_fields_absent", False, "sensitive fields present", finding)

    return _assert


def max_collection_size(limit: int) -> AssertionCallable:
    def _assert(status: int, body: Any, context: dict[str, Any]) -> AssertionResult:
        if not isinstance(body, (list, dict)):
            return AssertionResult("max_collection_size", True, "No collection body inspected")
        if isinstance(body, list):
            size = len(body)
        else:
            results = body.get("results") or body.get("data") or []
            size = len(results) if isinstance(results, list) else 0
        if size <= limit:
            return AssertionResult("max_collection_size", True, f"Collection size {size} <= {limit}")
        mapping = API_MAPPINGS["pagination"]
        finding = make_finding(
            check="pagination",
            severity="low",
            title="Response collection exceeds expected page size",
            evidence=f"Observed {size} item(s), expected <= {limit}.",
            recommendation="Enforce maximum page size server-side and ignore excessive client limits.",
            category=CATEGORY_HARDENING,
            confidence="medium",
            confidence_score=0.65,
            cwe=mapping["cwe"],
            owasp=mapping["owasp"],
            bugcrowd_vrt=mapping["vrt"],
        )
        return AssertionResult("max_collection_size", False, "collection too large", finding)

    return _assert


def no_reflected_mass_assignment(fields: Iterable[str]) -> AssertionCallable:
    fields_set = set(fields)

    def _assert(status: int, body: Any, context: dict[str, Any]) -> AssertionResult:
        if not isinstance(body, dict):
            return AssertionResult("no_reflected_mass_assignment", True,
                                   "Body is not an object; no fields inspected")
        reflected = sorted(f for f in fields_set if body.get(f) == context.get("request_body", {}).get(f))
        if not reflected:
            return AssertionResult("no_reflected_mass_assignment", True,
                                   "No forbidden submitted fields reflected")
        mapping = API_MAPPINGS["mass_assignment"]
        finding = make_finding(
            check="mass-assignment",
            severity="high",
            title="Potential mass assignment field accepted",
            evidence=f"Forbidden fields reflected/accepted: {reflected}",
            recommendation="Use explicit server-side allowlists for writable properties.",
            category=CATEGORY_EXPLOITABLE,
            confidence="medium",
            confidence_score=0.7,
            cwe=mapping["cwe"],
            owasp=mapping["owasp"],
            bugcrowd_vrt=mapping["vrt"],
        )
        return AssertionResult("no_reflected_mass_assignment", False,
                               "forbidden fields reflected", finding)

    return _assert


def run_assertions(assertions: Iterable[AssertionCallable], *,
                   status: int, body: Any,
                   context: Optional[dict[str, Any]] = None) -> list[AssertionResult]:
    ctx = context or {}
    return [assertion(status, body, ctx) for assertion in assertions]

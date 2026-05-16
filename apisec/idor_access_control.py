"""IDOR and access-control review helpers.

The functions here generate low-noise review candidates and compare captured
responses. They do not perform authenticated traffic by themselves.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
import re
from difflib import SequenceMatcher
from typing import Any, Iterable, Optional
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from apisec.findings import (
    CATEGORY_CHAINING,
    CONFIDENCE_HIGH,
    CONFIDENCE_MEDIUM,
    EXPLOITABILITY_CONDITIONAL,
    FINDING_TYPE_OBSERVATION,
    Finding,
    make_finding,
)


NUMERIC_RE = re.compile(r"(?<![a-zA-Z0-9])(\d{1,12})(?![a-zA-Z0-9])")
UUID_RE = re.compile(
    r"(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-([0-9a-f])[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\b"
)
HASH_RE = re.compile(r"(?i)\b[a-f0-9]{24,64}\b")
SENSITIVE_ADMIN_RE = re.compile(r"(?i)(^|/)(admin|manage|staff|internal|moderator)(/|$)")
ID_PARAM_RE = re.compile(r"(?i)(^|[_-])(id|uuid|user|account|tenant|org|order|invoice|owner)([_-]|$)")


@dataclass
class IDCandidate:
    """A predictable identifier discovered in a URL."""

    url: str
    location: str
    name: str
    value: str
    kind: str
    variants: list[str]
    risk: str

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable identifier candidate."""
        return asdict(self)


@dataclass
class AccessComparison:
    """Comparison between owner and alternate-object responses."""

    baseline_status: int
    alternate_status: int
    similarity: float
    verdict: str
    reason: str

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable comparison."""
        return asdict(self)


def discover_id_candidates(urls: Iterable[str], *, max_candidates: int = 200) -> list[IDCandidate]:
    """Find predictable IDs in path and query strings."""
    candidates: list[IDCandidate] = []
    seen: set[tuple[str, str, str]] = set()
    for url in urls:
        parsed = urlparse(url)
        path_candidates = _path_candidates(url, parsed.path)
        query_candidates = _query_candidates(url, parsed.query)
        for candidate in [*path_candidates, *query_candidates]:
            key = (candidate.url, candidate.location, candidate.value)
            if key in seen:
                continue
            seen.add(key)
            candidates.append(candidate)
            if len(candidates) >= max_candidates:
                return candidates
    return candidates


def build_idor_probe_plan(
    urls: Iterable[str],
    *,
    session_labels: Iterable[str] = ("user_a", "user_b"),
    max_candidates: int = 100,
) -> dict[str, Any]:
    """Build a manual IDOR/BOLA probe plan for accounts controlled by the tester."""
    candidates = discover_id_candidates(urls, max_candidates=max_candidates)
    labels = list(session_labels)
    steps = []
    for candidate in candidates:
        steps.append({
            "candidate": candidate.to_dict(),
            "sessions": labels,
            "manual_steps": [
                "Request the original URL with the owner account.",
                "Request the variant URL with another account you control.",
                "Compare status, object owner fields, and response shape.",
                "Stop if the endpoint changes state or is outside program scope.",
            ],
        })
    return {
        "kind": "idor-access-control-plan",
        "candidate_count": len(candidates),
        "session_labels": labels,
        "candidates": [candidate.to_dict() for candidate in candidates],
        "steps": steps,
    }


def build_idor_plan_from_openapi(inventory: dict[str, Any]) -> dict[str, Any]:
    """Build access-control review candidates from OpenAPI inventory."""
    urls = [str(op.get("path") or "") for op in inventory.get("operations") or []]
    plan = build_idor_probe_plan(urls)
    admin_routes = []
    for op in inventory.get("operations") or []:
        path = str(op.get("path") or "")
        if SENSITIVE_ADMIN_RE.search(path):
            admin_routes.append({
                "method": op.get("method"),
                "path": path,
                "auth_required": bool(op.get("auth_required")),
                "review": "Verify role authorization with common-user and admin sessions.",
            })
    plan["admin_route_reviews"] = admin_routes
    return plan


def compare_access_responses(
    baseline_status: int,
    baseline_body: str,
    alternate_status: int,
    alternate_body: str,
) -> AccessComparison:
    """Compare owner and alternate-object responses for IDOR review."""
    if alternate_status in {401, 403, 404}:
        return AccessComparison(
            baseline_status=baseline_status,
            alternate_status=alternate_status,
            similarity=0.0,
            verdict="protected",
            reason="alternate request was rejected or not found",
        )
    similarity = _body_similarity(baseline_body, alternate_body)
    if 200 <= baseline_status < 300 and 200 <= alternate_status < 300 and similarity >= 0.72:
        return AccessComparison(
            baseline_status=baseline_status,
            alternate_status=alternate_status,
            similarity=similarity,
            verdict="review_possible_idor",
            reason="alternate object returned a successful response with similar structure",
        )
    if baseline_status != alternate_status:
        return AccessComparison(
            baseline_status=baseline_status,
            alternate_status=alternate_status,
            similarity=similarity,
            verdict="different_behavior",
            reason="status code changed",
        )
    return AccessComparison(
        baseline_status=baseline_status,
        alternate_status=alternate_status,
        similarity=similarity,
        verdict="inconclusive",
        reason="responses do not strongly indicate access-control bypass",
    )


def finding_from_access_comparison(url: str, comparison: AccessComparison) -> Optional[Finding]:
    """Create a conservative finding from an access comparison if warranted."""
    if comparison.verdict != "review_possible_idor":
        return None
    return make_finding(
        check="idor-access-control",
        severity="high",
        title="Possible object-level authorization bypass",
        evidence=(
            f"{url}: alternate object returned HTTP {comparison.alternate_status} "
            f"with structural similarity {comparison.similarity:.2f}."
        ),
        recommendation="Confirm with two accounts you control and include exact ownership evidence before reporting.",
        category=CATEGORY_CHAINING,
        confidence=CONFIDENCE_MEDIUM,
        confidence_score=0.68,
        exploitability=EXPLOITABILITY_CONDITIONAL,
        finding_type=FINDING_TYPE_OBSERVATION,
        owasp=["OWASP API1:2023 Broken Object Level Authorization"],
        metadata=comparison.to_dict(),
    )


def admin_route_findings(plan: dict[str, Any]) -> list[Finding]:
    """Create access-control review findings for admin-looking routes."""
    findings: list[Finding] = []
    for route in plan.get("admin_route_reviews") or []:
        findings.append(make_finding(
            check="admin-access-control",
            severity="high" if not route.get("auth_required") else "medium",
            title="Admin route requires role authorization review",
            evidence=f"{route.get('method')} {route.get('path')}: auth_required={route.get('auth_required')}",
            recommendation="Validate vertical access control with common-user and admin sessions.",
            category=CATEGORY_CHAINING,
            confidence=CONFIDENCE_HIGH,
            confidence_score=0.85,
            exploitability=EXPLOITABILITY_CONDITIONAL,
            finding_type=FINDING_TYPE_OBSERVATION,
            owasp=["OWASP API5:2023 Broken Function Level Authorization"],
        ))
    return findings


def _path_candidates(url: str, path: str) -> list[IDCandidate]:
    items: list[IDCandidate] = []
    for match in NUMERIC_RE.finditer(path):
        value = match.group(1)
        if len(value) >= 2 or int(value) > 1:
            items.append(IDCandidate(
                url=url,
                location="path",
                name="path_id",
                value=value,
                kind="numeric",
                variants=_numeric_variants(value),
                risk="incremental-id",
            ))
    for match in UUID_RE.finditer(path):
        value = match.group(0)
        version = match.group(1)
        items.append(IDCandidate(
            url=url,
            location="path",
            name="uuid",
            value=value,
            kind=f"uuid-v{version}",
            variants=[],
            risk="uuid-v1-predictable" if version == "1" else "uuid",
        ))
    return items


def _query_candidates(url: str, query: str) -> list[IDCandidate]:
    items: list[IDCandidate] = []
    for name, value in parse_qsl(query, keep_blank_values=True):
        if not ID_PARAM_RE.search(name):
            continue
        kind = "numeric" if value.isdigit() else "uuid" if UUID_RE.search(value) else "hash" if HASH_RE.search(value) else "identifier"
        variants = _numeric_variants(value) if value.isdigit() else []
        items.append(IDCandidate(
            url=url,
            location="query",
            name=name,
            value=value,
            kind=kind,
            variants=variants,
            risk="predictable-query-id" if variants else "object-reference",
        ))
    return items


def _numeric_variants(value: str) -> list[str]:
    number = int(value)
    return [str(number + 1), str(max(0, number - 1)), "1", "999999"]


def variant_url(url: str, candidate: IDCandidate, variant: str) -> str:
    """Return a URL with one ID candidate replaced by a variant value."""
    parsed = urlparse(url)
    if candidate.location == "query":
        params = parse_qsl(parsed.query, keep_blank_values=True)
        replaced = [(name, variant if name == candidate.name and value == candidate.value else value)
                    for name, value in params]
        return urlunparse(parsed._replace(query=urlencode(replaced)))
    path = parsed.path.replace(candidate.value, variant, 1)
    return urlunparse(parsed._replace(path=path))


def _body_similarity(a: str, b: str) -> float:
    left = _normalize_body(a)
    right = _normalize_body(b)
    if not left or not right:
        return 0.0
    return SequenceMatcher(None, left, right).ratio()


def _normalize_body(text: str) -> str:
    text = re.sub(r"\d+", "0", text[:200_000])
    text = re.sub(r"[a-f0-9]{16,}", "HEX", text, flags=re.I)
    return " ".join(re.findall(r"[A-Za-z0-9_:/.-]+", text))[:80_000]

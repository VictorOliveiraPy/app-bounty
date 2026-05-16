"""High-confidence filtering for rigorous authorized audits."""
from __future__ import annotations

from dataclasses import dataclass

from apisec.findings import (
    CATEGORY_EXPLOITABLE,
    EXPLOITABILITY_CONDITIONAL,
    EXPLOITABILITY_PRACTICAL,
    FINDING_TYPE_CONFIRMED,
    Finding,
    SEVERITY_RANK,
    sort_findings,
)


STRICT_MIN_CONFIDENCE = 0.85


DIRECT_SECURITY_FAILURE_TITLES = {
    "CORS reflects arbitrary origin with credentials",
    "HTTPS page submits a form over HTTP",
    "HTTPS page references active HTTP resources",
    "Password input is served over HTTP",
    "Redirect chain downgrades from HTTPS to HTTP",
    "TLS certificate is expired",
    "TLS handshake or certificate validation failed",
    "Obsolete TLS protocol negotiated",
}


@dataclass(frozen=True)
class RigorSplit:
    """Finding groups for strict reporting."""

    reported: list[Finding]
    strict: list[Finding]
    review: list[Finding]


def is_strict_finding(finding: Finding) -> bool:
    """Return True when a finding has enough evidence for strict reporting."""
    if finding.check in {"operational-safety", "reachability", "waf-cdn"}:
        return False
    if finding.severity == "info":
        return False
    if finding.confidence_score < STRICT_MIN_CONFIDENCE:
        return False

    if (
        finding.finding_type == FINDING_TYPE_CONFIRMED
        and finding.category == CATEGORY_EXPLOITABLE
        and finding.exploitability in {EXPLOITABILITY_PRACTICAL, EXPLOITABILITY_CONDITIONAL}
    ):
        return True

    if finding.title in DIRECT_SECURITY_FAILURE_TITLES:
        return SEVERITY_RANK.get(finding.severity, 0) >= SEVERITY_RANK["medium"]

    flow = finding.metadata.get("flow") if isinstance(finding.metadata, dict) else None
    if finding.check == "javascript-flow" and isinstance(flow, dict):
        return (
            flow.get("confidence") == "high"
            and flow.get("vulnerability_type") in {
                "dom_xss",
                "open_redirect",
                "client_side_injection",
                "prototype_pollution",
            }
            and SEVERITY_RANK.get(finding.severity, 0) >= SEVERITY_RANK["medium"]
        )

    if finding.check == "cookies" and finding.title.startswith("Cookie "):
        strong_cookie_evidence = (
            " missing Secure" in finding.title
            or " uses SameSite=None without Secure" in finding.title
        )
        return strong_cookie_evidence and SEVERITY_RANK.get(finding.severity, 0) >= SEVERITY_RANK["medium"]

    return False


def split_findings_for_rigor(findings: list[Finding], *, confirmed_only: bool) -> RigorSplit:
    """Split all findings into strict findings and a manual-review queue."""
    all_findings = sort_findings(findings)
    strict = sort_findings([finding for finding in all_findings if is_strict_finding(finding)])
    strict_ids = {id(finding) for finding in strict}
    review = sort_findings([finding for finding in all_findings if id(finding) not in strict_ids])
    reported = strict if confirmed_only else all_findings
    return RigorSplit(reported=reported, strict=strict, review=review)


def rigorous_notes(*, confirmed_only: bool) -> list[str]:
    """Return operator-facing notes for rigorous mode reports."""
    if confirmed_only:
        return [
            "Rigorous mode enabled: the primary findings list contains only high-confidence issues with direct evidence.",
            "Lower-confidence leads are preserved in review_findings and are not treated as vulnerabilities.",
        ]
    return [
        "Rigorous mode enabled: strict_findings identifies high-confidence issues, while findings keeps all observations.",
        "Review queue items are manual leads, not vulnerability claims.",
    ]

"""Shared finding model and classification helpers.

The framework keeps findings conservative by default. A finding is not just
"something missing"; it carries a category, confidence, exploitability, and
triage context so reports are useful without overstating impact.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Optional


CATEGORY_INFORMATIONAL = "informational"
CATEGORY_HARDENING = "hardening issue"
CATEGORY_EXPLOITABLE = "exploitable vulnerability"
CATEGORY_CHAINING = "requires chaining"

CONFIDENCE_LOW = "low"
CONFIDENCE_MEDIUM = "medium"
CONFIDENCE_HIGH = "high"

EXPLOITABILITY_NONE = "none"
EXPLOITABILITY_THEORETICAL = "theoretical"
EXPLOITABILITY_CONDITIONAL = "conditional"
EXPLOITABILITY_PRACTICAL = "practical"

FINDING_TYPE_CONFIRMED = "vulnerability"
FINDING_TYPE_OBSERVATION = "observation"
FINDING_TYPE_INFO = "information"


SEVERITY_RANK = {
    "critical": 5,
    "high": 4,
    "medium": 3,
    "low": 2,
    "info": 1,
}


@dataclass
class Finding:
    check: str
    severity: str
    title: str
    evidence: str
    recommendation: str
    category: str = CATEGORY_HARDENING
    confidence: str = CONFIDENCE_MEDIUM
    confidence_score: float = 0.5
    exploitability: str = EXPLOITABILITY_CONDITIONAL
    cwe: list[str] = field(default_factory=list)
    owasp: list[str] = field(default_factory=list)
    bugcrowd_vrt: Optional[str] = None
    reproducibility: str = "single observation; manually confirm before reporting"
    false_positive_notes: str = ""
    requires_chaining: bool = False
    remediation_effort: str = "medium"
    references: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)
    finding_type: str = FINDING_TYPE_OBSERVATION
    curl_command: Optional[str] = None

    def __post_init__(self) -> None:
        self.severity = self.severity.lower()
        self.confidence = self.confidence.lower()
        self.finding_type = self.finding_type.lower()
        self.confidence_score = max(0.0, min(1.0, float(self.confidence_score)))
        if self.requires_chaining:
            self.category = CATEGORY_CHAINING

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def make_finding(check: str, severity: str, title: str, evidence: str,
                 recommendation: str, **kwargs: Any) -> Finding:
    """Create a finding with conservative defaults derived from severity."""
    severity = severity.lower()
    category = kwargs.pop("category", default_category(severity))
    confidence = kwargs.pop("confidence", default_confidence(severity, category))
    confidence_score = kwargs.pop(
        "confidence_score", default_confidence_score(confidence, category))
    exploitability = kwargs.pop("exploitability",
                                default_exploitability(severity, category))
    finding_type = kwargs.pop("finding_type", default_finding_type(category))
    return Finding(
        check=check,
        severity=severity,
        title=title,
        evidence=evidence,
        recommendation=recommendation,
        category=category,
        confidence=confidence,
        confidence_score=confidence_score,
        exploitability=exploitability,
        finding_type=finding_type,
        **kwargs,
    )


def default_category(severity: str) -> str:
    if severity == "info":
        return CATEGORY_INFORMATIONAL
    if severity in {"low", "medium"}:
        return CATEGORY_HARDENING
    return CATEGORY_EXPLOITABLE


def default_confidence(severity: str, category: str) -> str:
    if category == CATEGORY_INFORMATIONAL:
        return CONFIDENCE_HIGH
    if category == CATEGORY_EXPLOITABLE and severity in {"high", "critical"}:
        return CONFIDENCE_MEDIUM
    return CONFIDENCE_MEDIUM


def default_confidence_score(confidence: str, category: str) -> float:
    base = {
        CONFIDENCE_LOW: 0.35,
        CONFIDENCE_MEDIUM: 0.65,
        CONFIDENCE_HIGH: 0.9,
    }.get(confidence, 0.5)
    if category == CATEGORY_INFORMATIONAL:
        return min(1.0, base + 0.05)
    if category == CATEGORY_CHAINING:
        return min(base, 0.6)
    return base


def default_exploitability(severity: str, category: str) -> str:
    if category == CATEGORY_INFORMATIONAL:
        return EXPLOITABILITY_NONE
    if category == CATEGORY_HARDENING:
        return EXPLOITABILITY_THEORETICAL
    if category == CATEGORY_CHAINING:
        return EXPLOITABILITY_CONDITIONAL
    if severity in {"high", "critical"}:
        return EXPLOITABILITY_PRACTICAL
    return EXPLOITABILITY_CONDITIONAL


def default_finding_type(category: str) -> str:
    if category == CATEGORY_EXPLOITABLE:
        return FINDING_TYPE_CONFIRMED
    if category == CATEGORY_INFORMATIONAL:
        return FINDING_TYPE_INFO
    return FINDING_TYPE_OBSERVATION


def sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(
        findings,
        key=lambda f: (SEVERITY_RANK.get(f.severity, 0), f.confidence_score),
        reverse=True,
    )

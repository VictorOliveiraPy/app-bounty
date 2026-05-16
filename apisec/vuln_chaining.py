"""Vulnerability chaining and impact scoring."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Iterable

from apisec.findings import Finding, SEVERITY_RANK, make_finding, sort_findings


SEVERITY_TO_CVSS = {
    "critical": 9.1,
    "high": 7.5,
    "medium": 5.3,
    "low": 3.1,
    "info": 0.0,
}
PII_MARKERS = ("email", "phone", "address", "cpf", "ssn", "passport", "pii", "personal data")
ADMIN_MARKERS = ("admin", "staff", "internal", "manage", "privilege")


@dataclass
class VulnerabilityChain:
    """A possible impact chain formed from multiple findings."""

    title: str
    severity: str
    cvss_score: float
    findings: list[str]
    impact: str
    confidence: str = "medium"
    recommendations: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable chain."""
        return asdict(self)


def build_chains(findings: Iterable[Finding | dict[str, Any]]) -> list[VulnerabilityChain]:
    """Identify likely vulnerability chains from a set of findings."""
    normalized = [_as_dict(finding) for finding in findings]
    checks = {str(item.get("check") or "") for item in normalized}
    text = "\n".join(
        f"{item.get('check')} {item.get('title')} {item.get('evidence')} {item.get('category')}"
        for item in normalized
    ).lower()
    chains: list[VulnerabilityChain] = []

    if ("cors" in checks or "cors-misconfiguration" in checks) and (
        "js-flow" in checks or "browser-dom" in checks or "dom_xss" in text
    ):
        chains.append(VulnerabilityChain(
            title="CORS weakness can amplify client-side injection impact",
            severity="high",
            cvss_score=8.1,
            findings=_titles_for(normalized, ("cors", "js", "browser", "dom")),
            impact="A client-side injection may be able to read authenticated API responses if CORS allows credentialed cross-origin access.",
            confidence="medium",
            recommendations=[
                "Fix DOM injection first.",
                "Restrict CORS origins to exact trusted origins.",
                "Retest with a controlled account only.",
            ],
        ))

    if ("api-bola" in checks or "idor-access-control" in checks) and _contains_any(text, PII_MARKERS):
        chains.append(VulnerabilityChain(
            title="Object authorization issue may expose personal data",
            severity="high",
            cvss_score=8.2,
            findings=_titles_for(normalized, ("bola", "idor", "pii", "personal")),
            impact="Object-level access-control weaknesses are higher impact when affected responses contain personal data.",
            confidence="medium",
            recommendations=[
                "Validate with two accounts controlled by the tester.",
                "Document only minimum necessary sample data.",
                "Enforce object ownership checks server-side.",
            ],
        ))

    if ("open-redirect" in checks or "client-open-redirect" in text) and (
        "oauth" in text or "auth" in text or "jwt" in checks
    ):
        chains.append(VulnerabilityChain(
            title="Open redirect may affect authentication flows",
            severity="medium",
            cvss_score=6.8,
            findings=_titles_for(normalized, ("redirect", "oauth", "auth", "jwt")),
            impact="Redirect weaknesses can become more serious when they interact with login, OAuth, or token flows.",
            confidence="low",
            recommendations=[
                "Review OAuth redirect URI allowlists.",
                "Use exact URL matching and signed state values.",
            ],
        ))

    if ("recon-asset-discovery" in checks or "history" in checks) and (
        "api-bola" in checks or "api-authentication" in checks or "idor-access-control" in checks
    ):
        chains.append(VulnerabilityChain(
            title="Asset discovery increases access-control attack surface",
            severity="medium",
            cvss_score=6.4,
            findings=_titles_for(normalized, ("history", "recon", "api", "idor")),
            impact="Historical or hidden endpoints can expose older access-control paths that need the same authorization checks.",
            confidence="medium",
            recommendations=[
                "Inventory owners for historical endpoints.",
                "Patch or retire legacy routes.",
            ],
        ))

    return _dedupe_chains(chains)


def estimate_cvss(finding: Finding | dict[str, Any], *, context: dict[str, Any] | None = None) -> dict[str, Any]:
    """Estimate CVSS v3.1-like score and severity from finding context."""
    item = _as_dict(finding)
    severity = str(item.get("severity") or "info").lower()
    score = SEVERITY_TO_CVSS.get(severity, 0.0)
    text = f"{item.get('title')} {item.get('evidence')} {item.get('check')}".lower()
    adjustments: list[str] = []
    if _contains_any(text, PII_MARKERS) or (context or {}).get("pii_exposed"):
        score += 0.8
        adjustments.append("PII context increases impact")
    if _contains_any(text, ADMIN_MARKERS) or (context or {}).get("admin_functionality"):
        score += 0.7
        adjustments.append("admin functionality increases impact")
    if "self-xss" in text or (context or {}).get("self_xss_only"):
        score -= 1.4
        adjustments.append("self-XSS lowers impact")
    score = max(0.0, min(10.0, round(score, 1)))
    adjusted = _severity_from_score(score)
    return {
        "score": score,
        "severity": adjusted,
        "base_severity": severity,
        "adjustments": adjustments,
        "vector_hint": _vector_hint(adjusted),
    }


def chain_findings(findings: Iterable[Finding | dict[str, Any]]) -> list[Finding]:
    """Create report findings for detected chains."""
    out: list[Finding] = []
    for chain in build_chains(findings):
        out.append(make_finding(
            check="vulnerability-chain",
            severity=chain.severity,
            title=chain.title,
            evidence=f"Chain components: {', '.join(chain.findings) or 'n/a'}",
            recommendation="; ".join(chain.recommendations) or "Review combined impact manually.",
            requires_chaining=True,
            confidence=chain.confidence,
            confidence_score=0.68 if chain.confidence == "medium" else 0.45,
            metadata=chain.to_dict(),
        ))
    return sort_findings(out)


def _as_dict(finding: Finding | dict[str, Any]) -> dict[str, Any]:
    if isinstance(finding, Finding):
        return finding.to_dict()
    return dict(finding)


def _contains_any(text: str, markers: Iterable[str]) -> bool:
    return any(marker in text for marker in markers)


def _titles_for(findings: list[dict[str, Any]], markers: Iterable[str]) -> list[str]:
    marker_list = tuple(markers)
    selected = []
    for finding in findings:
        blob = f"{finding.get('check')} {finding.get('title')} {finding.get('evidence')}".lower()
        if any(marker in blob for marker in marker_list):
            selected.append(str(finding.get("title") or finding.get("check") or "finding"))
    return selected[:8]


def _dedupe_chains(chains: list[VulnerabilityChain]) -> list[VulnerabilityChain]:
    seen = set()
    out = []
    for chain in chains:
        key = chain.title.lower()
        if key in seen:
            continue
        seen.add(key)
        out.append(chain)
    return sorted(out, key=lambda chain: (SEVERITY_RANK.get(chain.severity, 0), chain.cvss_score), reverse=True)


def _severity_from_score(score: float) -> str:
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0:
        return "low"
    return "info"


def _vector_hint(severity: str) -> str:
    return {
        "critical": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
        "high": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:L/A:N",
        "medium": "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:U/C:L/I:L/A:N",
        "low": "CVSS:3.1/AV:N/AC:H/PR:L/UI:R/S:U/C:L/I:N/A:N",
        "info": "n/a",
    }[severity]

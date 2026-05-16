"""Passive JavaScript analysis for authorized web reviews."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
import asyncio
import re
from typing import Any
from urllib.parse import urljoin

from apisec.findings import (
    CATEGORY_CHAINING,
    CATEGORY_HARDENING,
    CATEGORY_INFORMATIONAL,
    CONFIDENCE_HIGH,
    CONFIDENCE_LOW,
    CONFIDENCE_MEDIUM,
    EXPLOITABILITY_CONDITIONAL,
    EXPLOITABILITY_NONE,
    Finding,
    make_finding,
)
from apisec.http_client import SafeHttpClient
from apisec.js_flow_analyzer import JSFlowAnalyzer
from apisec.param_discovery import ParamDiscovery, ParamHint
from apisec.redaction import redact


SECRET_PATTERNS: dict[str, str] = {
    "aws_access_key": r"\bAKIA[0-9A-Z]{16}\b",
    "google_api_key": r"\bAIza[0-9A-Za-z_-]{35}\b",
    "jwt": r"\beyJ[a-zA-Z0-9_-]{8,}\.eyJ[a-zA-Z0-9_-]{8,}\.[a-zA-Z0-9_-]{8,}\b",
    "private_key": r"-----BEGIN (?:RSA |DSA |EC )?PRIVATE KEY-----",
    "named_secret": r"(?i)\b(?:api[_-]?key|secret|token|password)\b\s*[:=]\s*['\"][^'\"]{8,}['\"]",
}

ENDPOINT_CONTEXT_PATTERNS: tuple[tuple[str, str], ...] = (
    ("fetch", r"\bfetch\s*\(\s*['\"](?P<url>[^'\"]+)['\"]"),
    ("axios", r"\baxios\.(?:get|post|put|patch|delete)\s*\(\s*['\"](?P<url>[^'\"]+)['\"]"),
    ("xhr", r"\.open\s*\(\s*['\"](?:GET|POST|PUT|PATCH|DELETE)['\"]\s*,\s*['\"](?P<url>[^'\"]+)['\"]"),
    ("config_url", r"\burl\s*:\s*['\"](?P<url>[^'\"]+)['\"]"),
    ("base_url", r"\bbaseURL\s*[:=]\s*['\"](?P<url>[^'\"]+)['\"]"),
)

DANGEROUS_PATTERNS: dict[str, str] = {
    "eval": r"\beval\s*\(",
    "document_write": r"\bdocument\.write\s*\(",
    "inner_html_assignment": r"\.innerHTML\s*=",
    "postmessage_wildcard": r"\.postMessage\s*\([^,]+,\s*['\"]\*['\"]",
}

INTERNAL_HOST_RE = re.compile(
    r"\b(?:localhost|127\.0\.0\.1|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|"
    r"192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b",
    re.IGNORECASE,
)


@dataclass
class JSAnalysis:
    """Analysis result for one JavaScript resource."""

    url: str
    status_code: int | None
    size_bytes: int = 0
    endpoints: list[str] = field(default_factory=list)
    secrets: list[dict[str, str]] = field(default_factory=list)
    dangerous_patterns: list[dict[str, str]] = field(default_factory=list)
    internal_hosts: list[str] = field(default_factory=list)
    parameter_hints: list[ParamHint] = field(default_factory=list)
    flows: list[dict[str, Any]] = field(default_factory=list)
    flow_summary: dict[str, Any] = field(default_factory=dict)
    error: str | None = None

    def to_dict(self) -> dict:
        data = asdict(self)
        data["parameter_hints"] = [item.to_dict() for item in self.parameter_hints]
        return data


async def analyze_javascript_urls(
    client: SafeHttpClient,
    js_urls: list[str],
    *,
    base_url: str,
    max_files: int = 30,
) -> tuple[list[JSAnalysis], list[Finding]]:
    """Download and passively analyze JavaScript files with bounded volume."""
    analyses: list[JSAnalysis] = []
    findings: list[Finding] = []
    for js_url in js_urls[:max(0, max_files)]:
        analysis, js_findings = await analyze_javascript(client, js_url, base_url=base_url)
        analyses.append(analysis)
        findings.extend(js_findings)
    return analyses, findings


async def analyze_javascript(
    client: SafeHttpClient,
    js_url: str,
    *,
    base_url: str,
) -> tuple[JSAnalysis, list[Finding]]:
    """Download and passively analyze a JavaScript file."""
    result = await asyncio.to_thread(client.request, "GET", js_url)
    if result.response is None:
        return JSAnalysis(url=js_url, status_code=None, error=result.error or "no response"), []
    response = result.response
    content = response.text[:1_000_000]
    parameter_hints = ParamDiscovery().extract_from_js(content, source=js_url)
    flow_results = JSFlowAnalyzer().analyze(content, js_url)
    endpoint_contexts = extract_endpoints_with_context(content, base_url=base_url)
    analysis = JSAnalysis(
        url=js_url,
        status_code=response.status_code,
        size_bytes=len(content.encode("utf-8", errors="ignore")),
        endpoints=sorted({item["url"] for item in endpoint_contexts}),
        secrets=extract_secrets(content),
        dangerous_patterns=find_dangerous_patterns(content),
        internal_hosts=sorted(set(INTERNAL_HOST_RE.findall(content)))[:20],
        parameter_hints=parameter_hints,
        flows=list(flow_results.get("flows", [])),
        flow_summary={
            "flows_found": len(flow_results.get("flows", [])),
            "orphaned_sources": len(flow_results.get("orphaned_sources", [])),
            "orphaned_sinks": len(flow_results.get("orphaned_sinks", [])),
            "false_positives_avoided": flow_results.get("false_positives_avoided", 0),
            "previous_findings_suppressed": flow_results.get("previous_findings_suppressed", []),
            "endpoint_contexts": endpoint_contexts[:100],
        },
    )
    return analysis, findings_for_analysis(analysis)


def extract_secrets(content: str) -> list[dict[str, str]]:
    """Return redacted secret-looking matches from JavaScript content."""
    secrets: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for secret_type, pattern in SECRET_PATTERNS.items():
        for match in re.finditer(pattern, content):
            value = match.group(0)
            key = (secret_type, value)
            if key in seen:
                continue
            seen.add(key)
            secrets.append({
                "type": secret_type,
                "value": _mask_secret(value),
            })
            if len(secrets) >= 25:
                return secrets
    return secrets


def _mask_secret(value: str) -> str:
    if len(value) <= 12:
        return "***REDACTED***"
    return f"{value[:8]}***REDACTED***{value[-4:]}"


def extract_endpoints(content: str, *, base_url: str) -> set[str]:
    """Extract likely API endpoints from HTTP request contexts."""
    return {item["url"] for item in extract_endpoints_with_context(content, base_url=base_url)}


def extract_endpoints_with_context(content: str, *, base_url: str) -> list[dict[str, Any]]:
    """Extract endpoints only when they appear in an HTTP request context."""
    endpoints: list[dict[str, Any]] = []
    seen: set[str] = set()
    for context, pattern in ENDPOINT_CONTEXT_PATTERNS:
        for match in re.finditer(pattern, content, flags=re.IGNORECASE):
            endpoint = match.group("url").strip()
            normalized = _normalize_endpoint(endpoint, base_url=base_url)
            if not normalized or normalized in seen:
                continue
            seen.add(normalized)
            endpoints.append({
                "url": normalized,
                "raw": endpoint,
                "context": context,
                "line": content.count("\n", 0, match.start("url")) + 1,
            })
    return endpoints


def _normalize_endpoint(endpoint: str, *, base_url: str) -> str | None:
    if not endpoint or endpoint.startswith(("data:", "javascript:", "#", "mailto:", "tel:")):
        return None
    if not _is_likely_http_endpoint(endpoint):
        return None
    if endpoint.startswith(("http://", "https://", "/", "./", "../", "//")):
        return urljoin(base_url, endpoint)
    return urljoin(base_url, "/" + endpoint.lstrip("/"))


def _is_likely_http_endpoint(endpoint: str) -> bool:
    lowered = endpoint.lower()
    if lowered.startswith(("http://", "https://", "//")):
        return True
    if re.match(r"^/?(?:api/|api$|graphql$|graphql/|gql$|gql/|v\d+(?:/|$))", lowered):
        return True
    if lowered.endswith((".json", ".graphql")):
        return True
    return False


def find_dangerous_patterns(content: str) -> list[dict[str, str]]:
    """Find JavaScript patterns that deserve manual security review."""
    out: list[dict[str, str]] = []
    for name, pattern in DANGEROUS_PATTERNS.items():
        for match in re.finditer(pattern, content, flags=re.IGNORECASE):
            start = max(0, match.start() - 80)
            end = min(len(content), match.end() + 80)
            out.append({"type": name, "example": redact(content[start:end], max_len=180)})
            if len([item for item in out if item["type"] == name]) >= 3:
                break
    return out


def findings_for_analysis(analysis: JSAnalysis) -> list[Finding]:
    """Convert a JavaScript analysis result into conservative findings."""
    findings: list[Finding] = []
    for flow in analysis.flows:
        confidence = str(flow.get("confidence") or "low").lower()
        if confidence not in {"high", "medium"}:
            continue
        vulnerability_type = str(flow.get("vulnerability_type") or "client_side_injection")
        findings.append(make_finding(
            check="javascript-flow",
            severity="medium" if confidence == "high" else "low",
            title=f"Potential {flow.get('vulnerability', 'client-side injection')} data flow",
            evidence=(
                f"{analysis.url}:{flow.get('line')} source {flow.get('source')!r} "
                f"flows to sink {flow.get('sink')!r}: {flow.get('code_snippet')}"
            ),
            recommendation=_flow_recommendation(vulnerability_type),
            category=CATEGORY_CHAINING,
            confidence=CONFIDENCE_HIGH if confidence == "high" else CONFIDENCE_MEDIUM,
            confidence_score=0.85 if confidence == "high" else 0.65,
            exploitability=EXPLOITABILITY_CONDITIONAL,
            cwe=_flow_cwe(vulnerability_type),
            false_positive_notes="Static source-to-sink flow; verify execution path and sanitization manually before reporting.",
            metadata={"flow": flow},
        ))
    for secret in analysis.secrets:
        findings.append(make_finding(
            check="javascript",
            severity="high",
            title=f"Potential {secret['type']} exposed in JavaScript",
            evidence=f"{analysis.url}: {secret['value']}",
            recommendation="Remove hardcoded secrets from client-side JavaScript and rotate exposed credentials if confirmed.",
            category=CATEGORY_HARDENING,
            confidence=CONFIDENCE_MEDIUM,
            confidence_score=0.65,
            exploitability=EXPLOITABILITY_CONDITIONAL,
            cwe=["CWE-798"],
            false_positive_notes="Regex-based detection requires manual confirmation before reporting.",
        ))
    if analysis.internal_hosts:
        findings.append(make_finding(
            check="javascript",
            severity="low",
            title="Internal host references found in JavaScript",
            evidence=", ".join(analysis.internal_hosts[:10]),
            recommendation="Avoid exposing internal network names or development endpoints in production bundles.",
            category=CATEGORY_INFORMATIONAL,
            confidence=CONFIDENCE_HIGH,
            confidence_score=0.85,
            exploitability=EXPLOITABILITY_NONE,
        ))
    if analysis.endpoints:
        findings.append(make_finding(
            check="javascript",
            severity="info",
            title="API endpoints discovered in JavaScript",
            evidence=f"{analysis.url}: {', '.join(analysis.endpoints[:8])}",
            recommendation="Use discovered endpoints as a manual review inventory; do not treat endpoint presence as a vulnerability.",
            category=CATEGORY_INFORMATIONAL,
            confidence=CONFIDENCE_HIGH,
            confidence_score=0.9,
            exploitability=EXPLOITABILITY_NONE,
            metadata={"endpoint_contexts": analysis.flow_summary.get("endpoint_contexts", [])},
        ))
    return findings


def _flow_cwe(vulnerability_type: str) -> list[str]:
    return {
        "dom_xss": ["CWE-79"],
        "open_redirect": ["CWE-601"],
        "client_side_injection": ["CWE-20"],
        "postmessage_wildcard": ["CWE-346"],
        "prototype_pollution": ["CWE-1321"],
    }.get(vulnerability_type, ["CWE-20"])


def _flow_recommendation(vulnerability_type: str) -> str:
    if vulnerability_type == "dom_xss":
        return "Sanitize user input before inserting into DOM sinks; prefer textContent and safe DOM APIs over HTML sinks."
    if vulnerability_type == "open_redirect":
        return "Validate redirect destinations with a strict allowlist before assigning browser navigation sinks."
    if vulnerability_type == "postmessage_wildcard":
        return "Avoid wildcard postMessage origins and validate message source, origin, and payload schema."
    if vulnerability_type == "prototype_pollution":
        return "Avoid merging attacker-controlled parsed objects into broad targets; validate keys and block __proto__, prototype, and constructor."
    return "Validate and constrain user-controlled values before using them in client-side request or resource-loading sinks."

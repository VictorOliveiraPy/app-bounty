"""Passive API security analysis for OpenAPI/Swagger specifications.

The checks in this module do not send network traffic. They turn an API spec
and optional JWT into a low-noise review plan for bug bounty testing.
"""
from __future__ import annotations

import base64
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
import re
from typing import Any, Optional

from apisec.findings import (
    CATEGORY_CHAINING,
    CATEGORY_EXPLOITABLE,
    CATEGORY_HARDENING,
    CATEGORY_INFORMATIONAL,
    CONFIDENCE_HIGH,
    CONFIDENCE_LOW,
    CONFIDENCE_MEDIUM,
    EXPLOITABILITY_CONDITIONAL,
    EXPLOITABILITY_NONE,
    Finding,
    make_finding,
    sort_findings,
)
from apisec.openapi import build_inventory, load_spec


OBJECT_ID_NAMES = {
    "id",
    "uuid",
    "user_id",
    "account_id",
    "customer_id",
    "tenant_id",
    "org_id",
    "organization_id",
    "owner_id",
    "order_id",
    "invoice_id",
    "document_id",
}
ROLE_FIELD_NAMES = {
    "role",
    "roles",
    "is_admin",
    "isAdmin",
    "admin",
    "permission",
    "permissions",
    "scope",
    "scopes",
    "plan",
    "status",
}
MASS_ASSIGNMENT_FIELDS = OBJECT_ID_NAMES | ROLE_FIELD_NAMES | {
    "balance",
    "credit",
    "credits",
    "price",
    "amount",
    "verified",
    "email_verified",
    "mfa_enabled",
}
ADMIN_PATH_RE = re.compile(r"(?i)(^|/)(admin|manage|management|staff|internal|debug|dev)(/|$)")
API_VERSION_RE = re.compile(r"(?i)(^|/)(api/)?v(?P<version>\d+)(/|$)")
GRAPHQL_RE = re.compile(r"(?i)(^|/)(graphql|gql)(/|$)")
RATE_LIMIT_BYPASS_HEADERS = {
    "x-forwarded-for",
    "x-real-ip",
    "x-originating-ip",
    "cf-connecting-ip",
    "true-client-ip",
    "x-client-ip",
    "forwarded",
}
METHOD_OVERRIDE_HEADERS = {
    "x-http-method-override",
    "x-http-method",
    "x-method-override",
    "x-original-method",
}
WEAK_JWT_SECRETS = (
    "secret",
    "password",
    "changeme",
    "jwt",
    "test",
    "dev",
    "admin",
    "123456",
    "your-256-bit-secret",
)


@dataclass
class SafeProbe:
    """A non-executed manual probe suggestion."""

    kind: str
    method: str
    path: str
    purpose: str
    headers: dict[str, str] = field(default_factory=dict)
    body_hint: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "method": self.method,
            "path": self.path,
            "purpose": self.purpose,
            "headers": self.headers,
            "body_hint": self.body_hint,
        }


def analyze_api_security(
    spec_path: str,
    *,
    jwt_token: Optional[str] = None,
    json_out: Optional[str] = None,
    md_out: Optional[str] = None,
) -> dict[str, Any]:
    """Run a passive API security review from an OpenAPI/Swagger file."""
    spec = load_spec(spec_path)
    inventory = build_inventory(spec, spec_path=spec_path)
    findings, probes = analyze_inventory(inventory)
    from apisec.api_focus import analyze_api_focus
    api_target = (inventory.get("servers") or ["https://api.local"])[0]
    api_focus = analyze_api_focus(api_target, [], inventory=inventory)
    jwt_analysis = analyze_jwt(jwt_token) if jwt_token else None
    if jwt_analysis:
        findings.extend(jwt_analysis["findings"])
    findings.extend(api_focus.findings)
    findings = sort_findings(findings)
    summary = _summary(inventory, findings, probes, jwt_analysis)
    summary["api_focus_endpoints"] = len(api_focus.endpoints)
    summary["api_focus_categories"] = api_focus.category_counts
    result = {
        "kind": "api-security-audit",
        "source": spec_path,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "inventory": inventory,
        "summary": summary,
        "findings": [finding.to_dict() for finding in findings],
        "safe_probe_plan": [probe.to_dict() for probe in probes],
        "api_focus": api_focus.to_dict(),
        "jwt": _public_jwt_analysis(jwt_analysis),
    }
    if json_out:
        write_json(result, json_out)
    if md_out:
        write_markdown(result, md_out)
    return result


def analyze_inventory(inventory: dict[str, Any]) -> tuple[list[Finding], list[SafeProbe]]:
    """Analyze parsed OpenAPI inventory for API security review candidates."""
    findings: list[Finding] = []
    probes: list[SafeProbe] = []
    operations = inventory.get("operations") or []
    versions: dict[int, int] = {}
    for op in operations:
        path = str(op.get("path") or "")
        method = str(op.get("method") or "GET").upper()
        auth_required = bool(op.get("auth_required"))
        joined = " ".join([
            path,
            str(op.get("operation_id") or ""),
            " ".join(str(tag) for tag in op.get("tags") or []),
        ]).lower()

        version = _api_version(path)
        if version is not None:
            versions[version] = versions.get(version, 0) + 1
            if version <= 1:
                findings.append(_finding(
                    check="api-versioning",
                    severity="low",
                    title="Old API version is exposed",
                    affected=f"{method} {path}",
                    evidence=f"Path includes API version v{version}.",
                    recommendation="Confirm older API versions are patched, monitored, and intentionally exposed.",
                    category=CATEGORY_HARDENING,
                    confidence=CONFIDENCE_HIGH,
                    confidence_score=0.8,
                    exploitability=EXPLOITABILITY_CONDITIONAL,
                    owasp=["OWASP API9:2023 Improper Inventory Management"],
                ))

        if GRAPHQL_RE.search(path):
            findings.extend(_graphql_findings(op, auth_required))
            probes.extend(_graphql_probes(method, path))

        if ADMIN_PATH_RE.search(joined):
            severity = "high" if not auth_required else "medium"
            findings.append(_finding(
                check="api-authorization",
                severity=severity,
                title="Admin or internal-looking API route requires access-control review",
                affected=f"{method} {path}",
                evidence=f"Route metadata contains admin/internal markers; auth_required={auth_required}.",
                recommendation="Verify authentication, role authorization, audit logging, and external exposure.",
                category=CATEGORY_CHAINING,
                confidence=CONFIDENCE_HIGH,
                confidence_score=0.85,
                exploitability=EXPLOITABILITY_CONDITIONAL,
                owasp=["OWASP API5:2023 Broken Function Level Authorization"],
            ))

        if _has_bola_candidate(op):
            findings.append(_finding(
                check="api-bola",
                severity="high" if not auth_required else "medium",
                title="BOLA/IDOR candidate identified from object identifiers",
                affected=f"{method} {path}",
                evidence=_bola_evidence(op),
                recommendation="Test only with accounts you control by comparing object access across authorized sessions.",
                category=CATEGORY_CHAINING,
                confidence=CONFIDENCE_MEDIUM,
                confidence_score=0.65,
                exploitability=EXPLOITABILITY_CONDITIONAL,
                owasp=["OWASP API1:2023 Broken Object Level Authorization"],
            ))
            probes.append(SafeProbe(
                kind="bola-review",
                method=method,
                path=path,
                purpose="Compare responses for object IDs belonging to two accounts you control.",
            ))

        writable = _writable_fields(op)
        risky_writable = sorted(_field_leaf(field) for field in writable if _field_leaf(field) in _lower_set(MASS_ASSIGNMENT_FIELDS))
        if risky_writable:
            findings.append(_finding(
                check="api-mass-assignment",
                severity="medium",
                title="Mass assignment review candidate from writable sensitive fields",
                affected=f"{method} {path}",
                evidence=f"Writable sensitive-looking fields: {', '.join(sorted(set(risky_writable))[:20])}",
                recommendation="Use server-side allowlists for writable fields and ignore client-supplied role/owner/admin fields.",
                category=CATEGORY_CHAINING,
                confidence=CONFIDENCE_MEDIUM,
                confidence_score=0.7,
                exploitability=EXPLOITABILITY_CONDITIONAL,
                owasp=["OWASP API3:2023 Broken Object Property Level Authorization"],
            ))

        content_types = set(op.get("request_content_types") or [])
        content_finding = _content_type_finding(method, path, content_types)
        if content_finding:
            findings.append(content_finding)
            probes.append(SafeProbe(
                kind="content-type-negotiation",
                method=method,
                path=path,
                purpose="Replay the same valid request with an alternate documented Content-Type and compare authorization/validation behavior.",
                headers={"Content-Type": "alternate documented media type"},
            ))

        header_names = {
            str(param.get("name") or "").lower()
            for param in op.get("parameters") or []
            if str(param.get("in") or "").lower() == "header"
        }
        trusted_ip_headers = sorted(header_names & RATE_LIMIT_BYPASS_HEADERS)
        if trusted_ip_headers:
            findings.append(_finding(
                check="api-rate-limit-bypass",
                severity="medium",
                title="Client IP override headers are documented by the API",
                affected=f"{method} {path}",
                evidence=f"Header parameters: {', '.join(trusted_ip_headers)}",
                recommendation="Ensure these headers are accepted only from trusted proxies and cannot alter rate-limit identity from clients.",
                category=CATEGORY_CHAINING,
                confidence=CONFIDENCE_MEDIUM,
                confidence_score=0.65,
                exploitability=EXPLOITABILITY_CONDITIONAL,
                owasp=["OWASP API4:2023 Unrestricted Resource Consumption"],
            ))
        if "429" not in set(op.get("response_codes") or []):
            probes.append(SafeProbe(
                kind="rate-limit-review",
                method=method,
                path=path,
                purpose="Confirm whether documented rate limiting exists; do not run load tests without explicit permission.",
            ))

        override_headers = sorted(header_names & METHOD_OVERRIDE_HEADERS)
        if override_headers:
            findings.append(_finding(
                check="api-method-override",
                severity="medium",
                title="HTTP method override header is documented",
                affected=f"{method} {path}",
                evidence=f"Header parameters: {', '.join(override_headers)}",
                recommendation="Verify method override is disabled or strictly authorized before routing and access-control decisions.",
                category=CATEGORY_CHAINING,
                confidence=CONFIDENCE_HIGH,
                confidence_score=0.8,
                exploitability=EXPLOITABILITY_CONDITIONAL,
                owasp=["OWASP API5:2023 Broken Function Level Authorization"],
            ))

        if not auth_required and method.lower() in {"post", "put", "patch", "delete"}:
            findings.append(_finding(
                check="api-authentication",
                severity="high",
                title="State-changing API operation appears unauthenticated",
                affected=f"{method} {path}",
                evidence="OpenAPI security is empty or absent for a state-changing operation.",
                recommendation="Require authentication and authorization for state-changing operations unless intentionally public.",
                category=CATEGORY_EXPLOITABLE,
                confidence=CONFIDENCE_MEDIUM,
                confidence_score=0.75,
                exploitability=EXPLOITABILITY_CONDITIONAL,
                owasp=["OWASP API2:2023 Broken Authentication"],
            ))

        if auth_required and not {"401", "403"} & set(op.get("response_codes") or []):
            findings.append(_finding(
                check="api-authentication",
                severity="low",
                title="Protected API operation does not document auth failure responses",
                affected=f"{method} {path}",
                evidence=f"Responses documented: {', '.join(op.get('response_codes') or []) or 'none'}",
                recommendation="Document and test 401/403 behavior for protected operations.",
                category=CATEGORY_HARDENING,
                confidence=CONFIDENCE_HIGH,
                confidence_score=0.8,
                exploitability=EXPLOITABILITY_NONE,
                owasp=["OWASP API2:2023 Broken Authentication"],
            ))

    if len(versions) > 1:
        findings.append(_finding(
            check="api-versioning",
            severity="info",
            title="Multiple API versions are exposed in the specification",
            affected="OpenAPI inventory",
            evidence=", ".join(f"v{version}={count}" for version, count in sorted(versions.items())),
            recommendation="Track ownership and patch status for every exposed API version.",
            category=CATEGORY_INFORMATIONAL,
            confidence=CONFIDENCE_HIGH,
            confidence_score=0.9,
            exploitability=EXPLOITABILITY_NONE,
            owasp=["OWASP API9:2023 Improper Inventory Management"],
        ))
    return findings, probes


def analyze_jwt(token: str, *, weak_secrets: tuple[str, ...] = WEAK_JWT_SECRETS) -> dict[str, Any]:
    """Analyze a JWT offline for weak algorithms, expiration, and HMAC secrets."""
    raw = str(token or "").strip()
    if raw.lower().startswith("bearer "):
        raw = raw[7:].strip()
    parts = raw.split(".")
    findings: list[Finding] = []
    result: dict[str, Any] = {
        "valid_format": len(parts) == 3,
        "alg": None,
        "kid": None,
        "has_exp": False,
        "expired": False,
        "lifetime_seconds": None,
        "weak_secret_matched": None,
        "findings": findings,
    }
    if len(parts) != 3:
        findings.append(_finding(
            check="jwt",
            severity="low",
            title="JWT token could not be parsed",
            affected="provided token",
            evidence="Token does not have three dot-separated JWT parts.",
            recommendation="Provide a complete JWT if you want offline token review.",
            category=CATEGORY_INFORMATIONAL,
            confidence=CONFIDENCE_HIGH,
            confidence_score=0.9,
            exploitability=EXPLOITABILITY_NONE,
        ))
        return result
    try:
        header = _json_b64url(parts[0])
        payload = _json_b64url(parts[1])
    except (ValueError, json.JSONDecodeError) as exc:
        findings.append(_finding(
            check="jwt",
            severity="low",
            title="JWT token payload could not be decoded",
            affected="provided token",
            evidence=f"{exc.__class__.__name__}: {exc}",
            recommendation="Confirm the token is a standard compact JWT.",
            category=CATEGORY_INFORMATIONAL,
            confidence=CONFIDENCE_HIGH,
            confidence_score=0.9,
            exploitability=EXPLOITABILITY_NONE,
        ))
        return result
    alg = str(header.get("alg") or "")
    result.update({
        "alg": alg,
        "kid": header.get("kid"),
        "has_exp": "exp" in payload,
    })
    if alg.lower() == "none":
        findings.append(_finding(
            check="jwt",
            severity="high",
            title="JWT uses none algorithm",
            affected="provided token",
            evidence="Header alg is none.",
            recommendation="Reject unsigned JWTs and explicitly allow only expected algorithms.",
            category=CATEGORY_EXPLOITABLE,
            confidence=CONFIDENCE_HIGH,
            confidence_score=0.95,
            exploitability=EXPLOITABILITY_CONDITIONAL,
            owasp=["OWASP API2:2023 Broken Authentication"],
        ))
    if "exp" not in payload:
        findings.append(_finding(
            check="jwt",
            severity="medium",
            title="JWT has no expiration claim",
            affected="provided token",
            evidence="No exp claim was present.",
            recommendation="Use short-lived tokens with exp, iat, issuer, and audience validation.",
            category=CATEGORY_HARDENING,
            confidence=CONFIDENCE_HIGH,
            confidence_score=0.9,
            exploitability=EXPLOITABILITY_CONDITIONAL,
            owasp=["OWASP API2:2023 Broken Authentication"],
        ))
    else:
        now = int(datetime.now(timezone.utc).timestamp())
        exp = _int_or_none(payload.get("exp"))
        if exp is not None:
            result["expired"] = exp < now
    iat = _int_or_none(payload.get("iat"))
    exp = _int_or_none(payload.get("exp"))
    if iat is not None and exp is not None:
        lifetime = exp - iat
        result["lifetime_seconds"] = lifetime
        if lifetime > 60 * 60 * 24 * 7:
            findings.append(_finding(
                check="jwt",
                severity="low",
                title="JWT lifetime is long",
                affected="provided token",
                evidence=f"Token lifetime is {lifetime} seconds.",
                recommendation="Consider shorter access-token lifetimes and refresh-token rotation.",
                category=CATEGORY_HARDENING,
                confidence=CONFIDENCE_HIGH,
                confidence_score=0.85,
                exploitability=EXPLOITABILITY_CONDITIONAL,
                owasp=["OWASP API2:2023 Broken Authentication"],
            ))
    if alg in {"HS256", "HS384", "HS512"}:
        weak = _match_weak_hmac_secret(parts, alg, weak_secrets)
        if weak:
            result["weak_secret_matched"] = weak
            findings.append(_finding(
                check="jwt",
                severity="high",
                title="JWT HMAC signature validates with a weak secret",
                affected="provided token",
                evidence=f"Token signature validated with weak candidate secret {weak!r}.",
                recommendation="Rotate signing keys and use strong randomly generated secrets or asymmetric signing.",
                category=CATEGORY_EXPLOITABLE,
                confidence=CONFIDENCE_HIGH,
                confidence_score=0.95,
                exploitability=EXPLOITABILITY_CONDITIONAL,
                owasp=["OWASP API2:2023 Broken Authentication"],
            ))
    return result


def write_json(result: dict[str, Any], path: str) -> str:
    """Write API security JSON output with private permissions."""
    with open(path, "w") as f:
        json.dump(result, f, indent=2, ensure_ascii=False)
        f.write("\n")
    _chmod_private(path)
    return path


def write_markdown(result: dict[str, Any], path: str) -> str:
    """Write API security Markdown report."""
    summary = result.get("summary") or {}
    lines = [
        "# apisec - API Security Review",
        "",
        f"- **Source**: `{result.get('source')}`",
        f"- **Generated at**: `{result.get('generated_at')}`",
        "",
        "## Summary",
        "",
        f"- Operations: {summary.get('operation_count', 0)}",
        f"- Findings: {summary.get('finding_count', 0)}",
        f"- Safe probe suggestions: {summary.get('safe_probe_count', 0)}",
        f"- API focus endpoints: {summary.get('api_focus_endpoints', 0)}",
        "",
    ]
    severity_counts = summary.get("severity_counts") or {}
    if severity_counts:
        lines.extend(["| Severity | Count |", "|---|---:|"])
        for severity in ("critical", "high", "medium", "low", "info"):
            if severity_counts.get(severity):
                lines.append(f"| **{severity.upper()}** | {severity_counts[severity]} |")
        lines.append("")
    lines.extend(["## Findings", ""])
    for finding in result.get("findings") or []:
        lines.extend([
            f"### {str(finding.get('severity', '')).upper()} - {finding.get('title')}",
            "",
            f"- **Check**: {finding.get('check')}",
            f"- **Category**: {finding.get('category')}",
            f"- **Confidence**: {finding.get('confidence')} ({finding.get('confidence_score')})",
            f"- **Evidence**: {finding.get('evidence')}",
            f"- **Recommendation**: {finding.get('recommendation')}",
            "",
        ])
    if not result.get("findings"):
        lines.append("No API security findings from passive analysis.")
        lines.append("")
    api_focus = result.get("api_focus") or {}
    if api_focus.get("category_counts"):
        lines.extend(["## API Focus Categories", ""])
        lines.extend(["| Category | Endpoints |", "|---|---:|"])
        for category, count in api_focus["category_counts"].items():
            lines.append(f"| `{category}` | {count} |")
        lines.append("")
    if api_focus.get("safe_probe_plan"):
        lines.extend(["## API Focus Safe Probes", ""])
        for probe in api_focus["safe_probe_plan"][:80]:
            lines.append(f"- **{probe['category']}** `{probe['method']} {probe['url']}`: {probe['purpose']}")
        lines.append("")
    if result.get("safe_probe_plan"):
        lines.extend(["## Safe Manual Probe Plan", ""])
        for probe in result["safe_probe_plan"][:100]:
            lines.append(f"- **{probe['kind']}** `{probe['method']} {probe['path']}`: {probe['purpose']}")
        lines.append("")
    with open(path, "w") as f:
        f.write("\n".join(lines).rstrip() + "\n")
    _chmod_private(path)
    return path


def _graphql_findings(op: dict[str, Any], auth_required: bool) -> list[Finding]:
    method = str(op.get("method") or "POST").upper()
    path = str(op.get("path") or "")
    severity = "medium" if not auth_required else "low"
    return [_finding(
        check="api-graphql",
        severity=severity,
        title="GraphQL endpoint requires introspection/depth/batching review",
        affected=f"{method} {path}",
        evidence=f"GraphQL-looking path found; auth_required={auth_required}.",
        recommendation="Check introspection, query depth limits, batching limits, field suggestions, and authorization on resolvers.",
        category=CATEGORY_CHAINING,
        confidence=CONFIDENCE_HIGH,
        confidence_score=0.85,
        exploitability=EXPLOITABILITY_CONDITIONAL,
        owasp=["OWASP API4:2023 Unrestricted Resource Consumption", "OWASP API5:2023 Broken Function Level Authorization"],
    )]


def _graphql_probes(method: str, path: str) -> list[SafeProbe]:
    return [
        SafeProbe(
            kind="graphql-introspection",
            method=method,
            path=path,
            purpose="With permission, send a single introspection query and verify whether schema disclosure is intended.",
            body_hint='{"query":"query { __schema { queryType { name } } }"}',
        ),
        SafeProbe(
            kind="graphql-batching",
            method=method,
            path=path,
            purpose="With permission, compare single vs small batched queries to confirm batching controls.",
        ),
    ]


def _content_type_finding(method: str, path: str, content_types: set[str]) -> Optional[Finding]:
    if len(content_types) < 2:
        return None
    lowered = {item.lower() for item in content_types}
    risky_mix = (
        {"application/json", "application/xml"} <= lowered
        or "multipart/form-data" in lowered
        or "application/x-www-form-urlencoded" in lowered
    )
    if not risky_mix:
        return None
    return _finding(
        check="api-content-type",
        severity="medium",
        title="Multiple request content types require parser/authorization consistency review",
        affected=f"{method} {path}",
        evidence=f"Documented content types: {', '.join(sorted(content_types))}",
        recommendation="Ensure every parser path applies the same authentication, authorization, validation, and mass-assignment protections.",
        category=CATEGORY_CHAINING,
        confidence=CONFIDENCE_MEDIUM,
        confidence_score=0.65,
        exploitability=EXPLOITABILITY_CONDITIONAL,
        owasp=["OWASP API8:2023 Security Misconfiguration"],
    )


def _finding(
    *,
    check: str,
    severity: str,
    title: str,
    affected: str,
    evidence: str,
    recommendation: str,
    **kwargs: Any,
) -> Finding:
    metadata = dict(kwargs.pop("metadata", {}) or {})
    metadata["affected"] = affected
    return make_finding(
        check=check,
        severity=severity,
        title=title,
        evidence=f"{affected}: {evidence}",
        recommendation=recommendation,
        metadata=metadata,
        **kwargs,
    )


def _has_bola_candidate(op: dict[str, Any]) -> bool:
    path = str(op.get("path") or "").lower()
    if re.search(r"\{[^}]*(id|uuid|slug|key)[^}]*\}", path):
        return True
    for param in op.get("parameters") or []:
        name = str(param.get("name") or "").lower()
        if param.get("in") in {"path", "query"} and name in _lower_set(OBJECT_ID_NAMES):
            return True
    for field in _writable_fields(op):
        if _field_leaf(field) in _lower_set(OBJECT_ID_NAMES):
            return True
    return False


def _bola_evidence(op: dict[str, Any]) -> str:
    ids = []
    for param in op.get("parameters") or []:
        name = str(param.get("name") or "")
        if name.lower() in _lower_set(OBJECT_ID_NAMES) or param.get("in") == "path":
            ids.append(f"{param.get('in')}:{name}")
    for field in _writable_fields(op):
        if _field_leaf(field) in _lower_set(OBJECT_ID_NAMES):
            ids.append(f"body:{field}")
    return "Object identifier candidates: " + ", ".join(sorted(set(ids))[:20])


def _writable_fields(op: dict[str, Any]) -> set[str]:
    fields: set[str] = set()
    for values in (op.get("request_fields") or {}).values():
        fields.update(str(value) for value in values)
    return fields


def _field_leaf(field: str) -> str:
    return str(field).split(".")[-1].lower()


def _lower_set(values: set[str] | tuple[str, ...]) -> set[str]:
    return {str(value).lower() for value in values}


def _api_version(path: str) -> Optional[int]:
    match = API_VERSION_RE.search(path)
    if not match:
        return None
    try:
        return int(match.group("version"))
    except (TypeError, ValueError):
        return None


def _summary(
    inventory: dict[str, Any],
    findings: list[Finding],
    probes: list[SafeProbe],
    jwt_analysis: Optional[dict[str, Any]],
) -> dict[str, Any]:
    severity_counts: dict[str, int] = {}
    check_counts: dict[str, int] = {}
    for finding in findings:
        severity_counts[finding.severity] = severity_counts.get(finding.severity, 0) + 1
        check_counts[finding.check] = check_counts.get(finding.check, 0) + 1
    return {
        "operation_count": (inventory.get("summary") or {}).get("operation_count", 0),
        "finding_count": len(findings),
        "safe_probe_count": len(probes),
        "severity_counts": {
            severity: severity_counts[severity]
            for severity in ("critical", "high", "medium", "low", "info")
            if severity in severity_counts
        },
        "check_counts": check_counts,
        "jwt_analyzed": bool(jwt_analysis),
    }


def _public_jwt_analysis(jwt_analysis: Optional[dict[str, Any]]) -> Optional[dict[str, Any]]:
    if not jwt_analysis:
        return None
    return {
        "valid_format": jwt_analysis.get("valid_format"),
        "alg": jwt_analysis.get("alg"),
        "kid": jwt_analysis.get("kid"),
        "has_exp": jwt_analysis.get("has_exp"),
        "expired": jwt_analysis.get("expired"),
        "lifetime_seconds": jwt_analysis.get("lifetime_seconds"),
        "weak_secret_matched": bool(jwt_analysis.get("weak_secret_matched")),
    }


def _json_b64url(value: str) -> dict[str, Any]:
    decoded = _b64url_decode(value)
    parsed = json.loads(decoded.decode("utf-8"))
    if not isinstance(parsed, dict):
        raise ValueError("JWT part is not a JSON object")
    return parsed


def _b64url_decode(value: str) -> bytes:
    padded = value + "=" * (-len(value) % 4)
    return base64.urlsafe_b64decode(padded.encode("ascii"))


def _b64url_encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _match_weak_hmac_secret(parts: list[str], alg: str, weak_secrets: tuple[str, ...]) -> Optional[str]:
    digest = {
        "HS256": hashlib.sha256,
        "HS384": hashlib.sha384,
        "HS512": hashlib.sha512,
    }[alg]
    signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")
    signature = parts[2]
    for secret in weak_secrets:
        candidate = hmac.new(secret.encode("utf-8"), signing_input, digest).digest()
        if hmac.compare_digest(_b64url_encode(candidate), signature):
            return secret
    return None


def _int_or_none(value: Any) -> Optional[int]:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _chmod_private(path: str) -> None:
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass

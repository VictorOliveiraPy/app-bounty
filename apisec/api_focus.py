"""API-focused review planning from real discovered endpoints.

This module does not exploit targets. It classifies endpoints discovered from
crawl, JavaScript, historical URLs, or OpenAPI into high-value API review
areas and emits conservative findings plus safe manual probe plans.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import re
from typing import Any, Iterable, Optional
from urllib.parse import parse_qsl, urljoin, urlparse

from apisec.api_security import analyze_jwt
from apisec.findings import (
    CATEGORY_CHAINING,
    CATEGORY_HARDENING,
    CATEGORY_INFORMATIONAL,
    CONFIDENCE_HIGH,
    CONFIDENCE_MEDIUM,
    EXPLOITABILITY_CONDITIONAL,
    EXPLOITABILITY_NONE,
    FINDING_TYPE_OBSERVATION,
    Finding,
    make_finding,
    sort_findings,
)
from apisec.idor_access_control import discover_id_candidates


API_PATH_RE = re.compile(r"(?i)(^|/)(api|graphql|gql|rest|v\d+)(/|$)")
ID_RE = re.compile(r"(?i)(^|[_-])(id|uuid|user|account|customer|tenant|org|order|invoice|owner|shop|listing)([_-]|$)")

CATEGORY_RULES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("authenticated", ("auth", "login", "logout", "session", "sessions", "me", "profile", "account", "user", "users")),
    ("jwt", ("jwt", "token", "tokens", "refresh", "jwks", "bearer", ".well-known/jwks")),
    ("oauth", ("oauth", "authorize", "openid", "oidc", "sso", "redirect_uri", "client_id", "callback")),
    ("idor", ("{id}", "{user_id}", "{account_id}", "{order_id}", "{uuid}", "user_id", "account_id", "tenant_id")),
    ("reset-password", ("forgot", "reset", "password", "recovery", "magic", "otp", "mfa", "verify", "verification", "invite")),
    ("business-logic", ("cart", "checkout", "order", "payment", "coupon", "discount", "subscription", "refund", "wallet", "transfer", "payout", "invoice", "booking", "stock", "inventory", "quantity", "price")),
    ("upload", ("upload", "import", "file", "files", "avatar", "image", "media", "document", "attachment", "multipart")),
    ("race-condition", ("redeem", "coupon", "checkout", "payment", "transfer", "wallet", "stock", "inventory", "booking", "claim", "refund", "cancel", "approve", "accept")),
    ("privilege-escalation", ("admin", "role", "roles", "permission", "permissions", "scope", "scopes", "staff", "manage", "management", "tenant", "organization", "owner")),
    ("sqli", ("search", "query", "filter", "sort", "order_by", "where", "q=", "id=")),
)

STATE_CHANGING = {"POST", "PUT", "PATCH", "DELETE"}


@dataclass
class ApiEndpoint:
    """One API endpoint candidate."""

    method: str
    url: str
    path: str
    source: str
    auth_required: Optional[bool] = None
    categories: list[str] = field(default_factory=list)
    request_content_types: list[str] = field(default_factory=list)
    request_fields: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ApiFocusProbe:
    """One safe manual API probe suggestion."""

    category: str
    method: str
    url: str
    purpose: str
    sessions: list[str] = field(default_factory=list)
    safety: str = "Use only accounts/resources you control; stop on 429, captcha, or unexpected state change."
    steps: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ApiFocusAnalysis:
    """API focus result included in audit and advanced artifacts."""

    target: str
    generated_at: str
    endpoints: list[ApiEndpoint]
    category_counts: dict[str, int]
    findings: list[Finding]
    safe_probes: list[ApiFocusProbe]
    jwt: Optional[dict[str, Any]] = None
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "generated_at": self.generated_at,
            "endpoint_count": len(self.endpoints),
            "category_counts": self.category_counts,
            "endpoints": [endpoint.to_dict() for endpoint in self.endpoints],
            "findings": [finding.to_dict() for finding in self.findings],
            "safe_probe_plan": [probe.to_dict() for probe in self.safe_probes],
            "jwt": self.jwt,
            "notes": self.notes,
        }


def analyze_api_focus(
    target: str,
    urls: Iterable[str],
    *,
    inventory: Optional[dict[str, Any]] = None,
    jwt_token: Optional[str] = None,
    max_endpoints: int = 300,
) -> ApiFocusAnalysis:
    """Classify real endpoints and build a safe API review plan."""
    endpoints = _collect_endpoints(target, urls, inventory=inventory, max_endpoints=max_endpoints)
    category_counts = _category_counts(endpoints)
    findings = _findings_from_categories(category_counts, endpoints)
    safe_probes = _probes_for_endpoints(endpoints)
    jwt_public = None
    if jwt_token:
        jwt_analysis = analyze_jwt(jwt_token)
        findings.extend(jwt_analysis["findings"])
        jwt_public = {
            "valid_format": jwt_analysis.get("valid_format"),
            "alg": jwt_analysis.get("alg"),
            "kid": jwt_analysis.get("kid"),
            "has_exp": jwt_analysis.get("has_exp"),
            "expired": jwt_analysis.get("expired"),
            "lifetime_seconds": jwt_analysis.get("lifetime_seconds"),
            "weak_secret_matched": bool(jwt_analysis.get("weak_secret_matched")),
        }
    notes = []
    if not endpoints:
        notes.append("No API-looking endpoints were discovered from crawl, JavaScript, history, or OpenAPI.")
    return ApiFocusAnalysis(
        target=target,
        generated_at=datetime.now(timezone.utc).isoformat(),
        endpoints=endpoints,
        category_counts=category_counts,
        findings=sort_findings(findings),
        safe_probes=safe_probes,
        jwt=jwt_public,
        notes=notes,
    )


def _collect_endpoints(
    target: str,
    urls: Iterable[str],
    *,
    inventory: Optional[dict[str, Any]],
    max_endpoints: int,
) -> list[ApiEndpoint]:
    candidates: list[ApiEndpoint] = []
    seen: set[tuple[str, str]] = set()
    for raw_url in urls:
        endpoint = _endpoint_from_url(target, raw_url, source="discovered")
        if not endpoint:
            continue
        key = (endpoint.method, endpoint.url)
        if key in seen:
            continue
        seen.add(key)
        candidates.append(endpoint)
        if len(candidates) >= max_endpoints:
            return candidates
    if inventory:
        for op in inventory.get("operations") or []:
            endpoint = _endpoint_from_openapi(target, op)
            key = (endpoint.method, endpoint.url)
            if key in seen:
                continue
            seen.add(key)
            candidates.append(endpoint)
            if len(candidates) >= max_endpoints:
                return candidates
    return candidates


def _endpoint_from_url(target: str, raw_url: str, *, source: str) -> Optional[ApiEndpoint]:
    url = _absolute_url(target, str(raw_url or ""))
    parsed = urlparse(url)
    if not parsed.scheme or not parsed.netloc:
        return None
    path = parsed.path or "/"
    if not _looks_api_like(path, parsed.query):
        return None
    endpoint = ApiEndpoint(method="GET", url=url, path=path, source=source)
    endpoint.categories = _classify(endpoint, query=parsed.query)
    return endpoint


def _endpoint_from_openapi(target: str, op: dict[str, Any]) -> ApiEndpoint:
    method = str(op.get("method") or "GET").upper()
    path = str(op.get("path") or "/")
    url = _absolute_url(target, path)
    fields = sorted({
        str(field)
        for values in (op.get("request_fields") or {}).values()
        for field in values
    })
    endpoint = ApiEndpoint(
        method=method,
        url=url,
        path=path,
        source="openapi",
        auth_required=bool(op.get("auth_required")),
        request_content_types=list(op.get("request_content_types") or []),
        request_fields=fields[:100],
    )
    endpoint.categories = _classify(endpoint, security=op.get("security"))
    return endpoint


def _classify(endpoint: ApiEndpoint, *, query: str = "", security: Any = None) -> list[str]:
    haystack = " ".join([
        endpoint.method,
        endpoint.path,
        query,
        " ".join(endpoint.request_content_types),
        " ".join(endpoint.request_fields),
        str(security or ""),
    ]).lower()
    categories: set[str] = set()
    for category, markers in CATEGORY_RULES:
        if any(marker in haystack for marker in markers):
            categories.add(category)
    if endpoint.auth_required:
        categories.add("authenticated")
    if endpoint.method in STATE_CHANGING:
        categories.add("business-logic")
        if any(marker in haystack for marker in ("coupon", "payment", "transfer", "inventory", "booking", "refund")):
            categories.add("race-condition")
    if "multipart/form-data" in haystack:
        categories.add("upload")
    if any(ID_RE.search(name) for name, _ in parse_qsl(query, keep_blank_values=True)):
        categories.add("idor")
    if discover_id_candidates([endpoint.url], max_candidates=1):
        categories.add("idor")
    if "bearer" in haystack or "jwks" in haystack or "openid" in haystack:
        categories.add("jwt")
    if any(_field_leaf(field) in {"role", "roles", "is_admin", "admin", "permission", "permissions", "scope", "scopes", "owner_id", "tenant_id"} for field in endpoint.request_fields):
        categories.add("privilege-escalation")
    return sorted(categories)


def _category_counts(endpoints: list[ApiEndpoint]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for endpoint in endpoints:
        for category in endpoint.categories:
            counts[category] = counts.get(category, 0) + 1
    return {
        category: counts[category]
        for category in (
            "authenticated",
            "jwt",
            "oauth",
            "idor",
            "reset-password",
            "business-logic",
            "upload",
            "race-condition",
            "privilege-escalation",
            "sqli",
        )
        if category in counts
    }


def _findings_from_categories(counts: dict[str, int], endpoints: list[ApiEndpoint]) -> list[Finding]:
    findings: list[Finding] = []
    specs = {
        "authenticated": ("medium", "Authenticated API surface requires session and authorization matrix review", "Build anon/user/admin expectations and confirm 401/403/data-minimization behavior."),
        "jwt": ("medium", "JWT/token API surface requires token validation review", "Verify alg allowlist, exp/iat/aud/iss, key rotation, refresh-token rotation, and token revocation."),
        "oauth": ("medium", "OAuth/OIDC API surface requires redirect and scope review", "Verify exact redirect URI allowlists, PKCE, state/nonce, consent boundaries, and token audience."),
        "idor": ("high", "IDOR/BOLA API candidates discovered", "Test only with accounts and object IDs you control; compare owner vs alternate-account responses."),
        "reset-password": ("medium", "Password reset and account recovery flow requires abuse review", "Verify generic responses, one-time tokens, TTL, account enumeration resistance, and rate limits."),
        "business-logic": ("medium", "Business logic API endpoints require workflow abuse review", "Review discounts, payments, refunds, inventory, and state transitions with sandbox data only."),
        "upload": ("medium", "Upload API endpoints require parser/storage review", "Use benign files to validate auth, ownership, content-type handling, storage permissions, and metadata stripping."),
        "race-condition": ("medium", "Race-condition candidate endpoints discovered", "Start with sequential duplicate requests; run concurrent probes only if explicitly authorized and capped."),
        "privilege-escalation": ("high", "Privilege escalation API candidates discovered", "Verify common users cannot set roles, scopes, ownership, tenant, or admin-only fields."),
        "sqli": ("medium", "SQL injection probe candidates discovered in API parameters", "Run bounded GET SQLi probes and manually confirm any database error or boolean-difference evidence."),
    }
    for category, count in counts.items():
        severity, title, recommendation = specs[category]
        examples = _examples_for_category(endpoints, category)
        findings.append(make_finding(
            check=f"api-{category}",
            severity=severity,
            title=title,
            evidence=f"{count} endpoint(s): " + ", ".join(examples),
            recommendation=recommendation,
            category=CATEGORY_CHAINING,
            confidence=CONFIDENCE_HIGH if category in {"idor", "privilege-escalation"} else CONFIDENCE_MEDIUM,
            confidence_score=0.82 if category in {"idor", "privilege-escalation"} else 0.7,
            exploitability=EXPLOITABILITY_CONDITIONAL,
            finding_type=FINDING_TYPE_OBSERVATION,
            owasp=_owasp_for_category(category),
            false_positive_notes="API focus findings are prioritized review leads unless direct exploit evidence is attached.",
            metadata={"category": category, "endpoint_count": count, "examples": examples},
        ))
    if not counts and endpoints:
        findings.append(make_finding(
            check="api-focus",
            severity="info",
            title="API endpoints discovered without high-risk category markers",
            evidence=f"{len(endpoints)} API-looking endpoint(s) discovered.",
            recommendation="Review authentication, authorization, rate limits, and data minimization for the endpoint inventory.",
            category=CATEGORY_INFORMATIONAL,
            confidence=CONFIDENCE_HIGH,
            confidence_score=0.9,
            exploitability=EXPLOITABILITY_NONE,
        ))
    return findings


def _probes_for_endpoints(endpoints: list[ApiEndpoint], *, max_probes: int = 120) -> list[ApiFocusProbe]:
    probes: list[ApiFocusProbe] = []
    seen: set[tuple[str, str, str]] = set()
    for endpoint in endpoints:
        for category in endpoint.categories:
            key = (category, endpoint.method, endpoint.url)
            if key in seen:
                continue
            seen.add(key)
            probes.append(_probe_for(endpoint, category))
            if len(probes) >= max_probes:
                return probes
    return probes


def _probe_for(endpoint: ApiEndpoint, category: str) -> ApiFocusProbe:
    base_steps = {
        "authenticated": [
            "Request once anonymously and once with a valid low-privilege account.",
            "Confirm unauthenticated access returns 401/403 without sensitive data.",
            "Confirm object fields match the caller authorization and OAuth/JWT scope.",
        ],
        "jwt": [
            "Decode token header/payload offline and record alg, kid, iss, aud, iat, exp.",
            "Confirm expired, wrong-audience, and wrong-issuer tokens are rejected in a single bounded request each.",
            "Confirm refresh-token rotation and revocation with accounts you control.",
        ],
        "oauth": [
            "Confirm authorization code flow uses PKCE, state, nonce, and exact redirect URI matching.",
            "Check scope downscoping and token audience boundaries with a registered test client.",
            "Do not attempt open redirect chains outside the program scope.",
        ],
        "idor": [
            "Capture the owner response with account A.",
            "Request the same object or safe variant with account B that you control.",
            "Report only if account B receives account A data or can perform account A actions.",
        ],
        "reset-password": [
            "Use only an account you control and request one reset token.",
            "Verify generic response text, token single-use behavior, expiration, and post-reset session invalidation.",
            "Do not send repeated reset emails or enumerate third-party addresses.",
        ],
        "business-logic": [
            "Map the expected state machine before sending requests.",
            "Use sandbox or no-cost resources; avoid completing purchases or consuming inventory.",
            "Try one benign boundary case, then stop and document whether server-side validation holds.",
        ],
        "upload": [
            "Upload one benign small text/image file with an account you control.",
            "Check ownership, direct-object access, content-type consistency, size limits, and metadata exposure.",
            "Do not upload malware, web shells, or offensive content.",
        ],
        "race-condition": [
            "First replay the same safe action sequentially and confirm idempotency.",
            "Run concurrent probes only with explicit permission, low concurrency, and your own resource.",
            "Stop immediately if duplicate side effects or billing/inventory changes appear.",
        ],
        "privilege-escalation": [
            "Compare common-user and admin expectations for the endpoint.",
            "If a writable role/scope/owner field exists, send one valid request that includes a harmless extra field and confirm it is ignored.",
            "Never attempt to access or modify third-party accounts.",
        ],
        "sqli": [
            "Run the built-in bounded SQLi GET probes for query parameters.",
            "Treat database error signatures as strong evidence and boolean differences as review leads.",
            "Do not run time-based, UNION extraction, stacked queries, or destructive payloads.",
        ],
    }
    return ApiFocusProbe(
        category=category,
        method=endpoint.method,
        url=endpoint.url,
        purpose=_purpose_for_category(category),
        sessions=["anonymous", "user_a", "user_b"] if category in {"authenticated", "idor", "privilege-escalation"} else ["user_a"],
        steps=base_steps.get(category, ["Review manually with low-noise authorized requests."]),
    )


def _purpose_for_category(category: str) -> str:
    return {
        "authenticated": "Validate auth boundary and response minimization.",
        "jwt": "Validate token claims, signing, rotation, and revocation.",
        "oauth": "Validate OAuth/OIDC redirect, PKCE, state, nonce, and scopes.",
        "idor": "Validate object-level authorization with two controlled accounts.",
        "reset-password": "Validate recovery abuse controls without enumerating users.",
        "business-logic": "Validate server-side state and transaction invariants.",
        "upload": "Validate safe file handling and object ownership.",
        "race-condition": "Validate idempotency and duplicate-action protection.",
        "privilege-escalation": "Validate vertical access control and mass assignment resistance.",
        "sqli": "Validate SQLi signals with bounded GET-only probes.",
    }.get(category, "Review endpoint manually.")


def _examples_for_category(endpoints: list[ApiEndpoint], category: str) -> list[str]:
    examples = []
    for endpoint in endpoints:
        if category in endpoint.categories:
            examples.append(f"{endpoint.method} {endpoint.path}")
        if len(examples) >= 8:
            break
    return examples


def _owasp_for_category(category: str) -> list[str]:
    mapping = {
        "authenticated": ["OWASP API2:2023 Broken Authentication", "OWASP API5:2023 Broken Function Level Authorization"],
        "jwt": ["OWASP API2:2023 Broken Authentication"],
        "oauth": ["OWASP API2:2023 Broken Authentication"],
        "idor": ["OWASP API1:2023 Broken Object Level Authorization"],
        "reset-password": ["OWASP API2:2023 Broken Authentication"],
        "business-logic": ["OWASP API6:2023 Unrestricted Access to Sensitive Business Flows"],
        "upload": ["OWASP API8:2023 Security Misconfiguration"],
        "race-condition": ["OWASP API6:2023 Unrestricted Access to Sensitive Business Flows"],
        "privilege-escalation": ["OWASP API5:2023 Broken Function Level Authorization", "OWASP API3:2023 Broken Object Property Level Authorization"],
        "sqli": ["OWASP Top 10 A03:2021", "CWE-89"],
    }
    return mapping.get(category, [])


def _looks_api_like(path: str, query: str) -> bool:
    lowered = f"{path}?{query}".lower()
    if API_PATH_RE.search(path):
        return True
    return any(marker in lowered for _, markers in CATEGORY_RULES for marker in markers)


def _absolute_url(target: str, value: str) -> str:
    if value.startswith(("http://", "https://")):
        return value
    parsed = urlparse(target if "://" in target else f"https://{target}")
    root = f"{parsed.scheme}://{parsed.netloc}"
    return urljoin(root + "/", value.lstrip("/"))


def _field_leaf(field: str) -> str:
    return str(field).split(".")[-1].lower()

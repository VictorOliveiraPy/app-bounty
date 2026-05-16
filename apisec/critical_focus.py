"""Critical-impact focus for authorized API/web audits.

This module targets bug classes that usually matter in top-tier bounty reports:
auth bypass, arbitrary log/interaction disclosure, AI interaction log exposure,
DAST/executor/RCE surfaces, and SQLi-critical candidates. Active execution is
kept narrow: anonymous GET-only exposure probes against discovered endpoints,
with no exploit payloads and no state-changing requests.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Iterable, Optional
from urllib.parse import parse_qsl, urljoin, urlparse

from apisec.api_focus import ApiFocusAnalysis
from apisec.curl import generate_curl_command
from apisec.findings import (
    CATEGORY_CHAINING,
    CONFIDENCE_HIGH,
    CONFIDENCE_MEDIUM,
    EXPLOITABILITY_CONDITIONAL,
    FINDING_TYPE_OBSERVATION,
    Finding,
    make_finding,
    sort_findings,
)
from apisec.http_client import SafeHttpClient


SCENARIO_ORDER = (
    "critical-sqli",
    "auth-bypass",
    "collaborator-interactions",
    "ai-interaction-logs",
    "dast-rce-surface",
    "arbitrary-log-read",
)

SCENARIO_TITLES = {
    "critical-sqli": "Critical SQL injection candidates",
    "auth-bypass": "Authentication bypass candidates",
    "collaborator-interactions": "Collaborator/OAST interaction disclosure candidates",
    "ai-interaction-logs": "AI interaction log disclosure candidates",
    "dast-rce-surface": "DAST executor/RCE surface candidates",
    "arbitrary-log-read": "Arbitrary log/readback disclosure candidates",
}

SCENARIO_MARKERS = {
    "critical-sqli": (
        "search", "query", "filter", "where", "sql", "order_by", "sort",
    ),
    "auth-bypass": (
        "admin", "internal", "private", "dashboard", "account", "accounts", "users", "me", "profile",
        "settings", "tenant", "organization", "staff", "billing",
    ),
    "collaborator-interactions": (
        "collaborator", "oast", "interact", "interaction", "interactions", "poll", "dnslog",
        "callback", "webhook", "burp",
    ),
    "ai-interaction-logs": (
        "ai", "llm", "chat", "conversation", "conversations", "prompt", "completion", "transcript",
        "assistant", "messages", "ai-log", "interaction-log",
    ),
    "dast-rce-surface": (
        "dast", "scanner", "scan", "runner", "agent", "executor", "execute", "job", "worker",
        "task", "import", "template", "plugin", "extension", "webhook",
    ),
    "arbitrary-log-read": (
        "log", "logs", "audit", "events", "history", "trace", "traces", "session", "sessions",
        "request", "response", "recording",
    ),
}

SENSITIVE_BODY_MARKERS = {
    "auth-bypass": ("email", "user", "account", "tenant", "role", "permission", "token", "secret"),
    "collaborator-interactions": ("interaction", "collaborator", "dns", "http", "request", "response", "client", "secret"),
    "ai-interaction-logs": ("prompt", "completion", "message", "conversation", "assistant", "user", "model", "token"),
    "dast-rce-surface": ("scan", "scanner", "job", "agent", "runner", "status", "target", "command"),
    "arbitrary-log-read": ("log", "event", "trace", "request", "response", "session", "user", "ip"),
}

STATE_CHANGING_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
UNSAFE_GET_MARKERS = (
    "/logout", "/delete", "/destroy", "/remove", "/deactivate", "/disable",
    "/execute", "/exec", "/run", "/start", "/trigger", "/launch", "/scan/start",
)


@dataclass
class CriticalCandidate:
    """One high-impact endpoint candidate."""

    scenario: str
    method: str
    url: str
    path: str
    source: str
    reason: str
    safe_get_probe: bool = False
    parameters: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class CriticalProbeObservation:
    """One anonymous GET exposure observation."""

    scenario: str
    method: str
    url: str
    status_code: int
    content_type: str
    evidence: str
    markers: list[str] = field(default_factory=list)
    curl_command: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class CriticalSafeProbe:
    """Manual high-impact validation plan entry."""

    scenario: str
    method: str
    url: str
    purpose: str
    steps: list[str]
    safety: str = "Use only authorized targets, accounts, tokens, and resources you control."

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class CriticalFocusAnalysis:
    """Critical focus section included in audit/advanced artifacts."""

    target: str
    generated_at: str
    candidates: list[CriticalCandidate]
    scenario_counts: dict[str, int]
    findings: list[Finding]
    safe_probe_plan: list[CriticalSafeProbe]
    observations: list[CriticalProbeObservation] = field(default_factory=list)
    executed_probes: int = 0
    errors: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "generated_at": self.generated_at,
            "candidate_count": len(self.candidates),
            "scenario_counts": self.scenario_counts,
            "candidates": [candidate.to_dict() for candidate in self.candidates],
            "findings": [finding.to_dict() for finding in self.findings],
            "safe_probe_plan": [probe.to_dict() for probe in self.safe_probe_plan],
            "observations": [observation.to_dict() for observation in self.observations],
            "executed_probes": self.executed_probes,
            "errors": self.errors,
            "notes": self.notes,
        }


def analyze_critical_focus(
    target: str,
    urls: Iterable[str],
    *,
    inventory: Optional[dict[str, Any]] = None,
    api_focus: Optional[ApiFocusAnalysis] = None,
    max_candidates: int = 300,
) -> CriticalFocusAnalysis:
    """Build critical-impact candidates and safe validation plan."""
    candidates = _collect_candidates(
        target,
        urls,
        inventory=inventory,
        api_focus=api_focus,
        max_candidates=max_candidates,
    )
    counts = _scenario_counts(candidates)
    findings = _findings_from_candidates(candidates, counts)
    probes = _safe_probe_plan(candidates)
    notes = []
    if not candidates:
        notes.append("No critical-impact endpoint markers were found in discovered URLs or API inventory.")
    return CriticalFocusAnalysis(
        target=target,
        generated_at=datetime.now(timezone.utc).isoformat(),
        candidates=candidates,
        scenario_counts=counts,
        findings=sort_findings(findings),
        safe_probe_plan=probes,
        notes=notes,
    )


def run_critical_focus_probes(
    client: SafeHttpClient,
    analysis: CriticalFocusAnalysis,
    *,
    max_probes: int = 20,
) -> tuple[list[CriticalProbeObservation], list[Finding], int, list[str]]:
    """Run anonymous GET-only exposure probes for critical candidates."""
    observations: list[CriticalProbeObservation] = []
    findings: list[Finding] = []
    errors: list[str] = []
    executed = 0
    seen: set[str] = set()

    for candidate in analysis.candidates:
        if executed >= max(0, max_probes):
            break
        if not candidate.safe_get_probe or candidate.url in seen:
            continue
        seen.add(candidate.url)
        result = client.request(
            "GET",
            candidate.url,
            headers={"Accept": "application/json,text/plain;q=0.9,*/*;q=0.8"},
            allow_redirects=False,
            safety_ignore_statuses={401, 403, 404},
        )
        executed += 1
        response = result.response
        if response is None:
            errors.append(f"{candidate.url}: {result.error or 'probe failed'}")
            continue
        observation = _observation_from_response(candidate, response)
        if not observation:
            continue
        observations.append(observation)
        findings.append(_finding_from_observation(observation))
    return observations, sort_findings(findings), executed, errors


def attach_probe_results(
    analysis: CriticalFocusAnalysis,
    observations: list[CriticalProbeObservation],
    findings: list[Finding],
    executed: int,
    errors: list[str],
) -> CriticalFocusAnalysis:
    """Attach active safe probe results to an existing analysis."""
    analysis.observations = observations
    analysis.executed_probes = executed
    analysis.errors.extend(errors)
    analysis.findings = sort_findings([*analysis.findings, *findings])
    return analysis


def _collect_candidates(
    target: str,
    urls: Iterable[str],
    *,
    inventory: Optional[dict[str, Any]],
    api_focus: Optional[ApiFocusAnalysis],
    max_candidates: int,
) -> list[CriticalCandidate]:
    out: list[CriticalCandidate] = []
    seen: set[tuple[str, str, str]] = set()

    def add(method: str, url: str, source: str, extra_text: str = "") -> None:
        nonlocal out
        if len(out) >= max_candidates:
            return
        absolute = _absolute_url(target, url)
        parsed = urlparse(absolute)
        if not parsed.scheme or not parsed.netloc:
            return
        haystack = " ".join([method, parsed.path, parsed.query, extra_text]).lower()
        params = [name for name, _ in parse_qsl(parsed.query, keep_blank_values=True)]
        for scenario in _classify_scenarios(haystack, params):
            key = (scenario, method.upper(), absolute)
            if key in seen:
                continue
            seen.add(key)
            out.append(CriticalCandidate(
                scenario=scenario,
                method=method.upper(),
                url=absolute,
                path=parsed.path or "/",
                source=source,
                reason=_reason_for(scenario, haystack, params),
                safe_get_probe=_safe_for_anon_get(method, parsed.path),
                parameters=params[:25],
            ))

    for url in urls:
        add("GET", str(url or ""), "discovered")
    if api_focus:
        for endpoint in api_focus.endpoints:
            add(endpoint.method, endpoint.url, endpoint.source, " ".join(endpoint.categories))
    if inventory:
        for op in inventory.get("operations") or []:
            method = str(op.get("method") or "GET").upper()
            path = str(op.get("path") or "/")
            fields = " ".join(
                field
                for values in (op.get("request_fields") or {}).values()
                for field in values
            )
            add(method, path, "openapi", fields)
    return out


def _classify_scenarios(haystack: str, params: list[str]) -> list[str]:
    scenarios: list[str] = []
    for scenario in SCENARIO_ORDER:
        markers = SCENARIO_MARKERS[scenario]
        if any(marker in haystack for marker in markers):
            scenarios.append(scenario)
    param_names = {name.lower() for name in params}
    if (
        param_names & {"q", "query", "search", "filter", "where", "sort", "order", "order_by", "id", "user_id", "account_id"}
        and any(marker in haystack for marker in ("search", "query", "filter", "where", "sort", "order"))
        and "critical-sqli" not in scenarios
    ):
        scenarios.append("critical-sqli")
    idish = any(name.lower() in {"id", "user_id", "account_id", "tenant_id", "session_id", "interaction_id"} for name in params)
    if idish and any(marker in haystack for marker in ("log", "history", "interaction", "conversation", "session")):
        if "arbitrary-log-read" not in scenarios:
            scenarios.append("arbitrary-log-read")
    return scenarios


def _scenario_counts(candidates: list[CriticalCandidate]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for candidate in candidates:
        counts[candidate.scenario] = counts.get(candidate.scenario, 0) + 1
    return {scenario: counts[scenario] for scenario in SCENARIO_ORDER if scenario in counts}


def _findings_from_candidates(candidates: list[CriticalCandidate], counts: dict[str, int]) -> list[Finding]:
    findings: list[Finding] = []
    for scenario, count in counts.items():
        examples = _examples(candidates, scenario)
        severity = "high" if scenario != "critical-sqli" else "medium"
        confidence_score = 0.78 if scenario in {"auth-bypass", "collaborator-interactions", "ai-interaction-logs"} else 0.7
        findings.append(make_finding(
            check=f"critical-{scenario}",
            severity=severity,
            title=SCENARIO_TITLES[scenario],
            evidence=f"{count} candidate endpoint(s): " + ", ".join(examples),
            recommendation=_recommendation_for(scenario),
            category=CATEGORY_CHAINING,
            confidence=CONFIDENCE_HIGH if scenario in {"auth-bypass", "collaborator-interactions", "ai-interaction-logs"} else CONFIDENCE_MEDIUM,
            confidence_score=confidence_score,
            exploitability=EXPLOITABILITY_CONDITIONAL,
            finding_type=FINDING_TYPE_OBSERVATION,
            owasp=_owasp_for(scenario),
            false_positive_notes="Critical focus candidates are prioritized leads until access-control or data-exposure evidence is captured.",
            metadata={"scenario": scenario, "candidate_count": count, "examples": examples},
        ))
    return findings


def _safe_probe_plan(candidates: list[CriticalCandidate], *, max_probes: int = 120) -> list[CriticalSafeProbe]:
    probes: list[CriticalSafeProbe] = []
    seen: set[tuple[str, str]] = set()
    for candidate in candidates:
        key = (candidate.scenario, candidate.url)
        if key in seen:
            continue
        seen.add(key)
        probes.append(CriticalSafeProbe(
            scenario=candidate.scenario,
            method=candidate.method,
            url=candidate.url,
            purpose=_purpose_for(candidate.scenario),
            steps=_steps_for(candidate),
        ))
        if len(probes) >= max_probes:
            return probes
    return probes


def _observation_from_response(candidate: CriticalCandidate, response) -> Optional[CriticalProbeObservation]:
    if not (200 <= response.status_code < 300):
        return None
    body = (response.text or "")[:200_000].lower()
    content_type = response.headers.get("Content-Type", "")
    markers = [marker for marker in SENSITIVE_BODY_MARKERS.get(candidate.scenario, ()) if marker in body]
    jsonish = "json" in content_type.lower() or body.lstrip().startswith(("{", "["))
    if not markers and not jsonish:
        return None
    if candidate.scenario == "dast-rce-surface" and not markers:
        return None
    evidence = (
        f"anonymous GET returned HTTP {response.status_code}, content-type={content_type or 'unknown'}, "
        f"markers={', '.join(markers[:8]) or 'json-like response'}"
    )
    return CriticalProbeObservation(
        scenario=candidate.scenario,
        method="GET",
        url=candidate.url,
        status_code=response.status_code,
        content_type=content_type,
        evidence=evidence,
        markers=markers[:20],
        curl_command=generate_curl_command("GET", candidate.url, headers={"Accept": "application/json,text/plain;q=0.9,*/*;q=0.8"}),
    )


def _finding_from_observation(observation: CriticalProbeObservation) -> Finding:
    severity = "high"
    confidence_score = 0.82
    if observation.scenario in {"collaborator-interactions", "ai-interaction-logs"} and len(observation.markers) >= 3:
        severity = "critical"
        confidence_score = 0.86
    return make_finding(
        check=f"critical-exposure-{observation.scenario}",
        severity=severity,
        title=f"Anonymous exposure signal for {SCENARIO_TITLES.get(observation.scenario, observation.scenario)}",
        evidence=f"{observation.method} {observation.url}: {observation.evidence}",
        recommendation=_recommendation_for(observation.scenario),
        category=CATEGORY_CHAINING,
        confidence=CONFIDENCE_HIGH,
        confidence_score=confidence_score,
        exploitability=EXPLOITABILITY_CONDITIONAL,
        finding_type=FINDING_TYPE_OBSERVATION,
        owasp=_owasp_for(observation.scenario),
        false_positive_notes="Confirm expected authentication requirements and whether returned data belongs to another user before reporting.",
        metadata=observation.to_dict(),
        curl_command=observation.curl_command,
    )


def _safe_for_anon_get(method: str, path: str) -> bool:
    if method.upper() != "GET":
        return False
    lowered = path.lower()
    return not any(marker in lowered for marker in UNSAFE_GET_MARKERS)


def _absolute_url(target: str, value: str) -> str:
    if value.startswith(("http://", "https://")):
        return value
    parsed = urlparse(target if "://" in target else f"https://{target}")
    root = f"{parsed.scheme}://{parsed.netloc}"
    return urljoin(root + "/", value.lstrip("/"))


def _reason_for(scenario: str, haystack: str, params: list[str]) -> str:
    matched = [marker for marker in SCENARIO_MARKERS[scenario] if marker in haystack][:5]
    suffix = f"; parameters={', '.join(params[:6])}" if params else ""
    return f"matched markers: {', '.join(matched) or scenario}{suffix}"


def _examples(candidates: list[CriticalCandidate], scenario: str) -> list[str]:
    examples = []
    for candidate in candidates:
        if candidate.scenario == scenario:
            examples.append(f"{candidate.method} {candidate.path}")
        if len(examples) >= 8:
            break
    return examples


def _purpose_for(scenario: str) -> str:
    return {
        "critical-sqli": "Prioritize SQLi verification on data-backed query parameters.",
        "auth-bypass": "Check whether protected-looking endpoints return data anonymously or with the wrong role.",
        "collaborator-interactions": "Check for arbitrary retrieval of OAST/Collaborator interaction records.",
        "ai-interaction-logs": "Check for cross-user prompt, completion, transcript, or AI log disclosure.",
        "dast-rce-surface": "Map DAST scanner/executor surfaces before any opt-in payload testing.",
        "arbitrary-log-read": "Check for unauthenticated or cross-user log/history/session readback.",
    }[scenario]


def _steps_for(candidate: CriticalCandidate) -> list[str]:
    common = [
        "Request anonymously first; save status, headers, and only a redacted evidence snippet.",
        "Repeat with a low-privilege account you control and compare 401/403/data-minimization behavior.",
        "Stop on 429, challenge pages, or unexpected state change.",
    ]
    if candidate.scenario == "critical-sqli":
        return [
            "Run only the built-in bounded GET SQLi probes against query parameters.",
            "Prioritize endpoints with id/search/filter/sort parameters and database-looking response changes.",
            "Do not use time-based, UNION extraction, stacked queries, or destructive payloads.",
        ]
    if candidate.scenario == "collaborator-interactions":
        return common + [
            "Use two controlled accounts/projects if available and confirm account B cannot read account A interaction IDs.",
            "Report only redacted request metadata; do not include third-party interaction contents.",
        ]
    if candidate.scenario == "ai-interaction-logs":
        return common + [
            "Create a harmless prompt in account A, then confirm account B cannot retrieve the transcript/log by ID.",
            "Redact prompts, model output, tokens, and user identifiers in the report draft.",
        ]
    if candidate.scenario == "dast-rce-surface":
        return [
            "Do not trigger scans, runners, imports, plugins, webhooks, or executor actions automatically.",
            "Confirm anonymous/low-privilege access controls on list/status endpoints only.",
            "Use a program-approved sandbox before any payload, callback, or scan execution test.",
        ]
    return common


def _recommendation_for(scenario: str) -> str:
    return {
        "critical-sqli": "Verify parameterized queries, ORM binding, allowlisted sorting/filtering, and centralized query builders.",
        "auth-bypass": "Require authentication and server-side authorization on every protected route; add negative tests for anonymous/common-user access.",
        "collaborator-interactions": "Bind interaction retrieval to owner/project, require auth, use unguessable IDs plus authorization checks, and redact stored request data.",
        "ai-interaction-logs": "Bind AI logs/transcripts to owner and tenant, require auth, minimize retention, and redact tokens/secrets from logs.",
        "dast-rce-surface": "Keep DAST/executor functions behind strong auth, network isolation, job ownership checks, and sandboxed execution.",
        "arbitrary-log-read": "Protect logs/history/session records with object-level authorization, tenant scoping, and data minimization.",
    }[scenario]


def _owasp_for(scenario: str) -> list[str]:
    return {
        "critical-sqli": ["OWASP Top 10 A03:2021 Injection", "CWE-89"],
        "auth-bypass": ["OWASP API2:2023 Broken Authentication", "OWASP API5:2023 Broken Function Level Authorization"],
        "collaborator-interactions": ["OWASP API1:2023 Broken Object Level Authorization", "OWASP API3:2023 Broken Object Property Level Authorization"],
        "ai-interaction-logs": ["OWASP API1:2023 Broken Object Level Authorization", "OWASP API3:2023 Broken Object Property Level Authorization"],
        "dast-rce-surface": ["OWASP API5:2023 Broken Function Level Authorization", "OWASP API8:2023 Security Misconfiguration"],
        "arbitrary-log-read": ["OWASP API1:2023 Broken Object Level Authorization", "OWASP API3:2023 Broken Object Property Level Authorization"],
    }[scenario]

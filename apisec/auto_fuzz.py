"""Safe automatic fuzz fallback execution.

This executor is intentionally narrow: GET-only, bounded probe count, existing
scope/budget enforcement through SafeHttpClient, and review-lead findings
instead of exploit claims.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from apisec.curl import generate_curl_command
from apisec.findings import (
    CATEGORY_CHAINING,
    CATEGORY_HARDENING,
    CONFIDENCE_LOW,
    CONFIDENCE_MEDIUM,
    EXPLOITABILITY_CONDITIONAL,
    FINDING_TYPE_OBSERVATION,
    Finding,
    make_finding,
)
from apisec.http_client import SafeHttpClient
from apisec.response_diff import compare_responses
from apisec.smart_fuzzing import build_fuzzing_plan, detect_reflection


INTERESTING_PATH_MARKERS = (
    "config",
    "backup",
    "old",
    "graphql",
    "swagger",
    "openapi",
    "internal",
    "debug",
    "staging",
)


@dataclass
class AutoFuzzObservation:
    """One executed fuzz fallback observation."""

    kind: str
    method: str
    url: str
    reason: str
    baseline_status: int | None = None
    test_status: int | None = None
    parameter: str = ""
    value: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    curl_command: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class AutoFuzzResult:
    """Executed auto-fuzz fallback result."""

    planned: int = 0
    executed: int = 0
    skipped: int = 0
    observations: list[AutoFuzzObservation] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    triggered: bool = False
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["observations"] = [item.to_dict() for item in self.observations]
        return data


def run_auto_fuzz_fallback(
    client: SafeHttpClient,
    target: str,
    urls: list[str],
    *,
    max_probes: int = 30,
) -> tuple[AutoFuzzResult, list[Finding]]:
    """Execute safe fuzz probes and return review findings."""
    plan = build_fuzzing_plan(target, urls or [target], budget=max(0, max_probes))
    probes = [
        probe for probe in plan.get("probes", [])
        if probe.get("enabled_by_default") and str(probe.get("method", "")).upper() == "GET"
    ][:max(0, max_probes)]
    result = AutoFuzzResult(planned=int(plan.get("probe_count") or 0), triggered=True)
    findings: list[Finding] = []
    baseline_cache: dict[tuple[str, tuple[tuple[str, str], ...]], Any] = {}

    for probe in probes:
        url = str(probe.get("url") or "")
        headers = {str(k): str(v) for k, v in (probe.get("headers") or {}).items()}
        if not url:
            result.skipped += 1
            continue
        baseline_url = _baseline_url_for(probe, target)
        cache_key = (baseline_url, tuple())
        baseline = baseline_cache.get(cache_key)
        if baseline is None:
            baseline_result = client.request("GET", baseline_url)
            baseline = baseline_result.response
            if baseline is None:
                result.errors.append(f"{baseline_url}: {baseline_result.error or 'baseline failed'}")
                result.skipped += 1
                continue
            baseline_cache[cache_key] = baseline

        probe_result = client.request("GET", url, headers=headers or None)
        result.executed += 1
        response = probe_result.response
        if response is None:
            result.errors.append(f"{url}: {probe_result.error or 'probe failed'}")
            continue

        observation = _observation_for(probe, baseline, response, headers)
        if observation is None:
            continue
        result.observations.append(observation)
        finding = _finding_for_observation(observation)
        if finding:
            findings.append(finding)

    result.reason = (
        "Executed because no confirmed vulnerability was found before fallback fuzzing."
        if result.triggered else ""
    )
    return result, findings


def _baseline_url_for(probe: dict[str, Any], target: str) -> str:
    kind = str(probe.get("kind") or "")
    url = str(probe.get("url") or target)
    if kind == "parameter-discovery":
        param = str(probe.get("parameter") or "")
        parsed = urlparse(url)
        query = [(key, value) for key, value in parse_qsl(parsed.query, keep_blank_values=True) if key != param]
        return urlunparse(parsed._replace(query=urlencode(query)))
    if kind == "path-review":
        parsed = urlparse(target if "://" in target else f"https://{target}")
        return f"{parsed.scheme}://{parsed.netloc}/"
    return url


def _observation_for(probe: dict[str, Any], baseline, response, headers: dict[str, str]) -> AutoFuzzObservation | None:
    kind = str(probe.get("kind") or "fuzz")
    url = str(probe.get("url") or response.url)
    parameter = str(probe.get("parameter") or "")
    value = str(probe.get("value") or "")
    reason = ""

    if kind == "parameter-discovery":
        reflection = detect_reflection(response.text[:300_000], parameter, value)
        if reflection.get("value_reflected"):
            reason = f"parameter value reflected: {parameter}"
        else:
            diff = compare_responses(
                baseline.status_code,
                baseline.text,
                response.status_code,
                response.text,
            )
            if diff:
                reason = f"parameter changed response: {diff['reason']}"
    elif kind == "path-review":
        if 200 <= response.status_code < 300 and _interesting_path(url):
            ctype = response.headers.get("Content-Type", "")
            diff = compare_responses(
                baseline.status_code,
                baseline.text,
                response.status_code,
                response.text,
            )
            if "json" in ctype.lower() or diff:
                reason = f"interesting path returned HTTP {response.status_code}"
    elif kind == "header-review":
        diff = compare_responses(
            baseline.status_code,
            baseline.text,
            response.status_code,
            response.text,
        )
        if diff:
            reason = f"header changed response: {diff['reason']}"

    if not reason:
        return None
    return AutoFuzzObservation(
        kind=kind,
        method="GET",
        url=url,
        reason=reason,
        baseline_status=baseline.status_code,
        test_status=response.status_code,
        parameter=parameter,
        value=value,
        headers=headers,
        curl_command=generate_curl_command("GET", url, headers=headers or None),
    )


def _finding_for_observation(observation: AutoFuzzObservation) -> Finding | None:
    if observation.kind == "path-review":
        severity = "low"
        category = CATEGORY_HARDENING
        confidence = CONFIDENCE_MEDIUM
        confidence_score = 0.65
        title = "Auto fuzz found an interesting reachable path"
        recommendation = "Manually review exposure, authentication, caching, and whether this endpoint is intended to be public."
    elif observation.kind == "parameter-discovery":
        severity = "low"
        category = CATEGORY_CHAINING
        confidence = CONFIDENCE_MEDIUM
        confidence_score = 0.58
        title = "Auto fuzz found parameter-dependent behavior"
        recommendation = "Review hidden parameter handling, authorization, and output encoding before attempting any proof of concept."
    elif observation.kind == "header-review":
        severity = "info"
        category = CATEGORY_CHAINING
        confidence = CONFIDENCE_LOW
        confidence_score = 0.4
        title = "Auto fuzz found header-dependent behavior"
        recommendation = "Manually review whether custom headers affect routing, auth, cache, or method handling."
    else:
        return None
    return make_finding(
        check="auto-fuzz",
        severity=severity,
        title=title,
        evidence=f"{observation.method} {observation.url}: {observation.reason}",
        recommendation=recommendation,
        category=category,
        confidence=confidence,
        confidence_score=confidence_score,
        exploitability=EXPLOITABILITY_CONDITIONAL,
        finding_type=FINDING_TYPE_OBSERVATION,
        false_positive_notes="Auto-fuzz fallback observations are review leads, not confirmed vulnerabilities.",
        metadata=observation.to_dict(),
        curl_command=observation.curl_command,
    )


def _interesting_path(url: str) -> bool:
    path = urlparse(url).path.lower()
    return any(marker in path for marker in INTERESTING_PATH_MARKERS)

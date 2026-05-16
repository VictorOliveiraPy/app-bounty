"""Low-noise response difference probes for authorized audits."""
from __future__ import annotations

import asyncio
from dataclasses import asdict, dataclass, field
import re
from difflib import SequenceMatcher
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

from apisec.curl import generate_curl_command
from apisec.findings import (
    CATEGORY_CHAINING,
    CONFIDENCE_LOW,
    EXPLOITABILITY_CONDITIONAL,
    FINDING_TYPE_OBSERVATION,
    Finding,
    make_finding,
)
from apisec.http_client import SafeHttpClient


STRUCTURE_RE = re.compile(r"[A-Za-z0-9_:-]+")


@dataclass
class ResponseDiffObservation:
    """One observed response difference caused by a benign parameter value change."""

    url: str
    param: str
    baseline_status: int
    test_status: int
    similarity: float
    reason: str
    curl_command: str

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class ResponseDiffResult:
    """Collection of response difference probes."""

    tested: int = 0
    observations: list[ResponseDiffObservation] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        data = asdict(self)
        data["observations"] = [item.to_dict() for item in self.observations]
        return data


async def probe_response_differences(
    client: SafeHttpClient,
    urls: list[str],
    *,
    max_tests: int = 20,
) -> tuple[ResponseDiffResult, list[Finding]]:
    """Compare baseline responses with benign parameter variants."""
    result = ResponseDiffResult()
    findings: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    for url in urls:
        parsed = urlparse(url)
        params = parse_qs(parsed.query, keep_blank_values=True)
        if not params:
            continue
        baseline = await asyncio.to_thread(client.request, "GET", url)
        if baseline.response is None:
            result.errors.append(f"{url}: {baseline.error or 'baseline failed'}")
            continue
        for param, values in sorted(params.items()):
            if result.tested >= max_tests:
                return result, findings
            key = (parsed.netloc + parsed.path, param)
            if key in seen:
                continue
            seen.add(key)
            original = values[0] if values else ""
            candidates = _candidate_values(original)
            for candidate in candidates:
                if result.tested >= max_tests:
                    return result, findings
                test_params = dict(params)
                test_params[param] = [candidate]
                test_url = urlunparse(parsed._replace(query=urlencode(test_params, doseq=True)))
                result.tested += 1
                probe = await asyncio.to_thread(client.request, "GET", test_url)
                if probe.response is None:
                    result.errors.append(f"{test_url}: {probe.error or 'probe failed'}")
                    continue
                comparison = compare_responses(
                    baseline.response.status_code,
                    baseline.response.text,
                    probe.response.status_code,
                    probe.response.text,
                )
                if not comparison:
                    continue
                observation = ResponseDiffObservation(
                    url=test_url,
                    param=param,
                    baseline_status=baseline.response.status_code,
                    test_status=probe.response.status_code,
                    similarity=float(comparison["similarity"]),
                    reason=str(comparison["reason"]),
                    curl_command=generate_curl_command("GET", test_url),
                )
                result.observations.append(observation)
                findings.append(make_finding(
                    check="response-diff",
                    severity="info",
                    title="Parameter value changes response behavior",
                    evidence=(
                        f"{param} at {test_url}: {observation.reason}; "
                        f"similarity={observation.similarity:.2f}"
                    ),
                    recommendation="Manually review whether this behavior exposes object-level authorization or data-minimization issues.",
                    category=CATEGORY_CHAINING,
                    confidence=CONFIDENCE_LOW,
                    confidence_score=0.4,
                    exploitability=EXPLOITABILITY_CONDITIONAL,
                    finding_type=FINDING_TYPE_OBSERVATION,
                    false_positive_notes="Different responses are review leads, not confirmed data exposure.",
                    metadata=observation.to_dict(),
                    curl_command=observation.curl_command,
                ))
                break
    return result, findings


def compare_responses(status_a: int, text_a: str, status_b: int, text_b: str) -> dict | None:
    """Return a structural difference summary when two responses differ meaningfully."""
    if status_a != status_b:
        return {"reason": "status_code", "similarity": 0.0}
    structure_a = _structure(text_a)
    structure_b = _structure(text_b)
    if not structure_a or not structure_b:
        return None
    similarity = SequenceMatcher(None, structure_a, structure_b).ratio()
    if similarity < 0.55:
        return {"reason": "content_structure", "similarity": similarity}
    size_a = max(len(text_a), 1)
    size_delta = abs(len(text_a) - len(text_b)) / size_a
    if size_delta > 0.6:
        return {"reason": "content_size", "similarity": similarity}
    return None


def _candidate_values(original: str) -> list[str]:
    if original.isdigit():
        value = int(original)
        return [str(value + 1), str(max(0, value - 1)), "999999"]
    if not original:
        return ["1", "999999"]
    return [original + "2", "1", "999999"]


def _structure(text: str) -> str:
    compact = text[:250_000]
    compact = re.sub(r"\d+", "0", compact)
    return " ".join(STRUCTURE_RE.findall(compact))[:80_000]

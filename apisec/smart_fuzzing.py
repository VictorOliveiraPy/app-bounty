"""Non-destructive smart fuzzing planners."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
import re
from typing import Any, Iterable
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse


PARAM_WORDS = (
    "id", "user_id", "account_id", "admin", "debug", "test", "dev",
    "callback", "redirect", "return", "return_url", "next", "url",
)
PATH_WORDS = (
    "api", "api/v1", "api/v2", "internal", "admin", "dev", "staging",
    "backup", "old", "graphql", "config.json",
)
HEADER_TESTS = {
    "X-Original-URL": "/",
    "X-Rewrite-URL": "/",
    "X-Forwarded-For": "127.0.0.1",
    "X-Forwarded-Host": "example.test",
    "X-HTTP-Method-Override": "GET",
}


@dataclass
class FuzzingProbe:
    """One non-destructive fuzzing probe suggestion."""

    kind: str
    method: str
    url: str
    purpose: str
    parameter: str = ""
    value: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    enabled_by_default: bool = True

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable probe."""
        return asdict(self)


def build_parameter_discovery_plan(
    urls: Iterable[str],
    *,
    words: Iterable[str] = PARAM_WORDS,
    max_probes: int = 100,
) -> list[FuzzingProbe]:
    """Build low-volume hidden-parameter probes for URLs already discovered."""
    probes: list[FuzzingProbe] = []
    for url in urls:
        parsed = urlparse(url)
        existing = {name for name, _ in parse_qsl(parsed.query, keep_blank_values=True)}
        for word in words:
            if word in existing:
                continue
            value = _safe_value(word)
            query = parse_qsl(parsed.query, keep_blank_values=True)
            query.append((word, value))
            fuzzed = urlunparse(parsed._replace(query=urlencode(query)))
            probes.append(FuzzingProbe(
                kind="parameter-discovery",
                method="GET",
                url=fuzzed,
                parameter=word,
                value=value,
                purpose="Detect hidden parameters by comparing status, response shape, and reflection.",
                enabled_by_default=word not in {"admin", "dev"},
            ))
            if len(probes) >= max_probes:
                return probes
    return probes


def build_path_fuzzing_plan(
    base_url: str,
    *,
    words: Iterable[str] = PATH_WORDS,
    max_paths: int = 50,
) -> list[FuzzingProbe]:
    """Build a small path review plan; no requests are sent."""
    parsed = urlparse(base_url if "://" in base_url else f"https://{base_url}")
    root = f"{parsed.scheme}://{parsed.netloc}"
    probes = []
    for word in list(words)[:max_paths]:
        probes.append(FuzzingProbe(
            kind="path-review",
            method="GET",
            url=f"{root}/{str(word).strip('/')}",
            purpose="Single-request path existence review when scope permits.",
            enabled_by_default=word not in {"admin", "internal"},
        ))
    return probes


def build_header_fuzzing_plan(url: str) -> list[FuzzingProbe]:
    """Build safe header behavior probes for a single URL."""
    return [
        FuzzingProbe(
            kind="header-review",
            method="GET",
            url=url,
            headers={name: value},
            purpose="Compare response status and routing behavior with one custom header.",
            enabled_by_default=name not in {"X-Forwarded-For", "X-Forwarded-Host"},
        )
        for name, value in HEADER_TESTS.items()
    ]


def build_fuzzing_plan(target: str, urls: Iterable[str], *, budget: int = 200) -> dict[str, Any]:
    """Build a bounded non-destructive fuzzing plan."""
    param_budget = max(0, budget // 2)
    urls_list = list(urls)
    param_probes = build_parameter_discovery_plan(urls_list, max_probes=param_budget)
    path_budget = max(0, budget - len(param_probes))
    probes = [
        *param_probes,
        *build_path_fuzzing_plan(target, max_paths=path_budget),
    ]
    if urls_list:
        probes.extend(build_header_fuzzing_plan(urls_list[0])[: max(0, budget - len(probes))])
    probes = probes[:budget]
    return {
        "kind": "smart-fuzzing-plan",
        "target": target,
        "budget": budget,
        "probe_count": len(probes),
        "enabled_by_default": sum(1 for probe in probes if probe.enabled_by_default),
        "manual_review": sum(1 for probe in probes if not probe.enabled_by_default),
        "probes": [probe.to_dict() for probe in probes],
        "safety": "All probes are GET-only plan entries unless a caller explicitly executes them inside scope.",
    }


def detect_reflection(response_text: str, parameter: str, value: str) -> dict[str, Any]:
    """Detect whether a benign parameter value is reflected in a response body."""
    text = response_text or ""
    reflected_value = bool(value and value in text)
    reflected_name = bool(parameter and re.search(rf"\b{re.escape(parameter)}\b", text))
    return {
        "parameter": parameter,
        "value_reflected": reflected_value,
        "name_reflected": reflected_name,
        "finding_candidate": reflected_value,
    }


def _safe_value(word: str) -> str:
    if word in {"debug", "test", "dev"}:
        return "true"
    if word in {"id", "user_id", "account_id"}:
        return "1"
    if word in {"callback", "redirect", "return", "return_url", "next", "url"}:
        return "https://example.test/"
    return "apisec"

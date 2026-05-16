"""Low-noise SQL injection probes for authorized audits.

The probes here are intentionally bounded and non-destructive: GET requests
only, no time delays, no UNION extraction, and no write-oriented payloads.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
import re
from difflib import SequenceMatcher
from typing import Optional
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

from apisec.curl import generate_curl_command
from apisec.findings import (
    CATEGORY_EXPLOITABLE,
    CONFIDENCE_HIGH,
    EXPLOITABILITY_PRACTICAL,
    Finding,
    make_finding,
)
from apisec.http_client import SafeHttpClient
from apisec.redaction import redact


SQLI_BODY_LIMIT = 300_000
SAFETY_IGNORE_5XX = {500, 501, 502, 503, 504}

SQL_ERROR_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("mysql", re.compile(r"(?i)(you have an error in your sql syntax|mysql_fetch|mysql_num_rows|mariadb server version)")),
    ("postgresql", re.compile(r"(?i)(postgresql.*error|pg_query\(\)|syntax error at or near|unterminated quoted string)")),
    ("mssql", re.compile(r"(?i)(unclosed quotation mark after the character string|microsoft ole db provider for sql server|odbc sql server driver|sql server.*incorrect syntax)")),
    ("oracle", re.compile(r"(?i)(ora-\d{5}|quoted string not properly terminated)")),
    ("sqlite", re.compile(r"(?i)(sqlite.*(syntax|error)|sqliteexception)")),
    ("jdbc", re.compile(r"(?i)(jdbc.*sqlexception|java\.sql\.sqlexception)")),
    ("pdo", re.compile(r"(?i)(pdoexception|sqlstate\[[0-9a-z]+\])")),
)


@dataclass
class SqlInjectionObservation:
    """One SQLi signal observed from a safe parameter probe."""

    url: str
    param: str
    technique: str
    evidence: str
    baseline_status: int
    test_status: int
    true_url: str = ""
    false_url: str = ""
    true_similarity: float = 0.0
    false_similarity: float = 0.0
    curl_command: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class SqlInjectionProbeResult:
    """Collection of SQLi probes."""

    tested: int = 0
    observations: list[SqlInjectionObservation] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        data = asdict(self)
        data["observations"] = [item.to_dict() for item in self.observations]
        return data


def probe_sql_injection(
    client: SafeHttpClient,
    urls: list[str],
    *,
    max_tests: int = 20,
) -> tuple[SqlInjectionProbeResult, list[Finding]]:
    """Probe query parameters for SQLi error and boolean-behavior signals."""
    result = SqlInjectionProbeResult()
    findings: list[Finding] = []
    seen: set[tuple[str, str]] = set()

    for url in urls:
        parsed = urlparse(url)
        params = parse_qs(parsed.query, keep_blank_values=True)
        if not params:
            continue

        baseline = client.request("GET", url)
        if baseline.response is None:
            result.errors.append(f"{url}: {baseline.error or 'baseline failed'}")
            continue
        baseline_errors = _sql_error_labels(baseline.response.text)

        for param, values in sorted(params.items()):
            if result.tested >= max_tests:
                return result, findings
            key = (parsed.netloc + parsed.path, param)
            if key in seen:
                continue
            seen.add(key)
            original = values[0] if values else ""

            error_finding = _probe_error_based(
                client,
                parsed_url=url,
                parsed=parsed,
                params=params,
                param=param,
                original=original,
                baseline_status=baseline.response.status_code,
                baseline_errors=baseline_errors,
                result=result,
                max_tests=max_tests,
            )
            if error_finding:
                findings.append(error_finding)
                continue

            boolean_finding = _probe_boolean_based(
                client,
                parsed=parsed,
                params=params,
                param=param,
                original=original,
                baseline_status=baseline.response.status_code,
                baseline_text=baseline.response.text,
                result=result,
                max_tests=max_tests,
            )
            if boolean_finding:
                findings.append(boolean_finding)

    return result, findings


def _probe_error_based(
    client: SafeHttpClient,
    *,
    parsed_url: str,
    parsed,
    params: dict[str, list[str]],
    param: str,
    original: str,
    baseline_status: int,
    baseline_errors: set[str],
    result: SqlInjectionProbeResult,
    max_tests: int,
) -> Optional[Finding]:
    if result.tested >= max_tests:
        return None
    test_url = _replace_param(parsed, params, param, _quote_probe_value(original))
    result.tested += 1
    probe = client.request(
        "GET",
        test_url,
        safety_ignore_statuses=SAFETY_IGNORE_5XX,
    )
    if probe.response is None:
        result.errors.append(f"{test_url}: {probe.error or 'quote probe failed'}")
        return None

    evidence = _new_sql_error_evidence(probe.response.text, baseline_errors)
    if not evidence:
        return None

    observation = SqlInjectionObservation(
        url=test_url,
        param=param,
        technique="error-signature",
        evidence=evidence,
        baseline_status=baseline_status,
        test_status=probe.response.status_code,
        curl_command=generate_curl_command("GET", test_url),
    )
    result.observations.append(observation)
    return make_finding(
        check="sqli",
        severity="high",
        title="SQL injection error signature observed",
        evidence=f"{param} at {test_url}: {evidence}",
        recommendation="Use parameterized queries or prepared statements and return generic database errors.",
        category=CATEGORY_EXPLOITABLE,
        confidence=CONFIDENCE_HIGH,
        confidence_score=0.9,
        exploitability=EXPLOITABILITY_PRACTICAL,
        cwe=["CWE-89"],
        owasp=["OWASP Top 10 A03:2021"],
        bugcrowd_vrt="Server-Side Injection",
        reproducibility="single safe quote probe produced a database error signature",
        false_positive_notes=(
            "Database error signatures are strong SQLi evidence, but confirm impact "
            "inside program rules before reporting."
        ),
        metadata=observation.to_dict(),
        curl_command=observation.curl_command,
    )


def _probe_boolean_based(
    client: SafeHttpClient,
    *,
    parsed,
    params: dict[str, list[str]],
    param: str,
    original: str,
    baseline_status: int,
    baseline_text: str,
    result: SqlInjectionProbeResult,
    max_tests: int,
) -> Optional[Finding]:
    if result.tested + 2 > max_tests:
        return None

    true_value, false_value = _boolean_probe_values(original)
    true_url = _replace_param(parsed, params, param, true_value)
    false_url = _replace_param(parsed, params, param, false_value)
    result.tested += 2
    true_probe = client.request(
        "GET",
        true_url,
        safety_ignore_statuses=SAFETY_IGNORE_5XX,
    )
    false_probe = client.request(
        "GET",
        false_url,
        safety_ignore_statuses=SAFETY_IGNORE_5XX,
    )
    if true_probe.response is None:
        result.errors.append(f"{true_url}: {true_probe.error or 'boolean true probe failed'}")
        return None
    if false_probe.response is None:
        result.errors.append(f"{false_url}: {false_probe.error or 'boolean false probe failed'}")
        return None

    signal = _boolean_signal(
        baseline_status,
        baseline_text,
        true_probe.response.status_code,
        true_probe.response.text,
        false_probe.response.status_code,
        false_probe.response.text,
    )
    if signal is None:
        return None

    observation = SqlInjectionObservation(
        url=true_url,
        param=param,
        technique="boolean-difference",
        evidence=signal["reason"],
        baseline_status=baseline_status,
        test_status=true_probe.response.status_code,
        true_url=true_url,
        false_url=false_url,
        true_similarity=float(signal["true_similarity"]),
        false_similarity=float(signal["false_similarity"]),
        curl_command=generate_curl_command("GET", false_url),
    )
    result.observations.append(observation)
    return make_finding(
        check="sqli",
        severity="medium",
        title="Boolean SQL injection behavior observed",
        evidence=(
            f"{param} changed response behavior between true/false probes; "
            f"true_similarity={observation.true_similarity:.2f}, "
            f"false_similarity={observation.false_similarity:.2f}"
        ),
        recommendation="Review the parameterized query path and validate with a manual, in-scope SQLi proof.",
        category=CATEGORY_EXPLOITABLE,
        confidence=CONFIDENCE_HIGH,
        confidence_score=0.86,
        exploitability=EXPLOITABILITY_PRACTICAL,
        cwe=["CWE-89"],
        owasp=["OWASP Top 10 A03:2021"],
        bugcrowd_vrt="Server-Side Injection",
        reproducibility="paired true/false GET probes produced a meaningful response difference",
        false_positive_notes=(
            "Boolean response differences can be caused by search logic or routing; "
            "confirm manually before submitting."
        ),
        metadata=observation.to_dict(),
        curl_command=observation.curl_command,
    )


def _replace_param(parsed, params: dict[str, list[str]], param: str, value: str) -> str:
    test_params = dict(params)
    test_params[param] = [value]
    return urlunparse(parsed._replace(query=urlencode(test_params, doseq=True)))


def _quote_probe_value(original: str) -> str:
    if not original:
        return "'"
    return f"{original}'"


def _boolean_probe_values(original: str) -> tuple[str, str]:
    stripped = original.strip()
    if stripped and re.fullmatch(r"-?\d+", stripped):
        return f"{stripped} AND 1=1", f"{stripped} AND 1=2"
    prefix = stripped or "apisec"
    return f"{prefix}' AND '1'='1", f"{prefix}' AND '1'='2"


def _new_sql_error_evidence(text: str, baseline_labels: set[str]) -> str:
    for label, pattern in SQL_ERROR_PATTERNS:
        if label in baseline_labels:
            continue
        match = pattern.search(text[:SQLI_BODY_LIMIT])
        if match:
            return f"{label}: {redact(match.group(0), 180)}"
    return ""


def _sql_error_labels(text: str) -> set[str]:
    body = text[:SQLI_BODY_LIMIT]
    return {label for label, pattern in SQL_ERROR_PATTERNS if pattern.search(body)}


def _boolean_signal(
    baseline_status: int,
    baseline_text: str,
    true_status: int,
    true_text: str,
    false_status: int,
    false_text: str,
) -> Optional[dict[str, float | str]]:
    true_similarity = _response_similarity(baseline_text, true_text)
    false_similarity = _response_similarity(baseline_text, false_text)
    pair_similarity = _response_similarity(true_text, false_text)

    if true_status == baseline_status and false_status != true_status and true_similarity >= 0.65:
        return {
            "reason": f"status_code true={true_status} false={false_status}",
            "true_similarity": true_similarity,
            "false_similarity": false_similarity,
        }
    if true_similarity >= 0.74 and false_similarity <= 0.48 and pair_similarity <= 0.58:
        return {
            "reason": f"content_difference pair_similarity={pair_similarity:.2f}",
            "true_similarity": true_similarity,
            "false_similarity": false_similarity,
        }
    return None


def _response_similarity(text_a: str, text_b: str) -> float:
    return SequenceMatcher(None, _structure(text_a), _structure(text_b)).ratio()


def _structure(text: str) -> str:
    compact = text[:SQLI_BODY_LIMIT]
    compact = re.sub(r"\d+", "0", compact)
    compact = re.sub(r"\s+", " ", compact)
    return compact[:80_000]

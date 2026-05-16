"""False-positive reduction, anomaly detection, and feedback helpers."""
from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
import json
import os
import re
from statistics import mean, median, pstdev
from typing import Any, Iterable, Optional
from urllib.parse import urlparse

from apisec.findings import Finding, SEVERITY_RANK


@dataclass
class ResponseMetric:
    """Metadata used for response anomaly detection."""

    url: str
    status_code: int
    size_bytes: int
    duration_ms: float

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable response metric."""
        return asdict(self)


def deduplicate_findings(findings: Iterable[Finding | dict[str, Any]]) -> list[dict[str, Any]]:
    """Remove duplicate findings across similar URLs and evidence."""
    seen: set[str] = set()
    out: list[dict[str, Any]] = []
    for finding in findings:
        item = _as_dict(finding)
        key = _finding_key(item)
        if key in seen:
            continue
        seen.add(key)
        out.append(item)
    return out


def validate_context(finding: Finding | dict[str, Any], *, context: Optional[dict[str, Any]] = None) -> dict[str, Any]:
    """Validate finding context and return suppression/priority hints."""
    item = _as_dict(finding)
    context = context or {}
    check = str(item.get("check") or "").lower()
    title = str(item.get("title") or "").lower()
    evidence = str(item.get("evidence") or "").lower()
    suppressed = False
    reasons: list[str] = []
    if "cors" in check or "cors" in title:
        allow_origin = str(context.get("access_control_allow_origin") or "").lower()
        allow_credentials = str(context.get("access_control_allow_credentials") or "").lower()
        has_auth = bool(context.get("auth_context"))
        if allow_origin != "*" and "reflected" not in evidence:
            suppressed = True
            reasons.append("CORS issue lacks wildcard/reflected origin evidence.")
        if allow_credentials != "true" and has_auth:
            reasons.append("Credentialed impact is not demonstrated.")
    if "header" in check and item.get("severity") in {"medium", "high"}:
        reasons.append("Header issues are usually hardening unless exploitability is shown.")
    return {
        "suppressed": suppressed,
        "reasons": reasons,
        "priority_score": priority_score(item, context=context),
    }


def detect_anomalies(metrics: Iterable[ResponseMetric | dict[str, Any]]) -> list[dict[str, Any]]:
    """Identify unusually large or slow responses from captured metadata."""
    rows = [_metric_dict(metric) for metric in metrics]
    if not rows:
        return []
    sizes = [max(0, int(row.get("size_bytes") or 0)) for row in rows]
    durations = [max(0.0, float(row.get("duration_ms") or 0.0)) for row in rows]
    size_avg = mean(sizes)
    size_median = median(sizes)
    size_std = pstdev(sizes) if len(sizes) > 1 else 0.0
    dur_avg = mean(durations)
    dur_median = median(durations)
    dur_std = pstdev(durations) if len(durations) > 1 else 0.0
    anomalies: list[dict[str, Any]] = []
    for row in rows:
        size = int(row.get("size_bytes") or 0)
        duration = float(row.get("duration_ms") or 0.0)
        reasons = []
        if (size_std and size > size_avg + (2.5 * size_std)) or (size_median and size > size_median * 5 and size > 1000):
            reasons.append("large-response")
        if (dur_std and duration > dur_avg + (2.5 * dur_std)) or (dur_median and duration > dur_median * 5 and duration > 500):
            reasons.append("slow-response")
        if reasons:
            anomalies.append({"metric": row, "reasons": reasons})
    return anomalies


def priority_score(finding: Finding | dict[str, Any], *, context: Optional[dict[str, Any]] = None) -> float:
    """Rank findings by likely validity and impact."""
    item = _as_dict(finding)
    context = context or {}
    severity = str(item.get("severity") or "info").lower()
    score = SEVERITY_RANK.get(severity, 1) * 15.0
    score += float(item.get("confidence_score") or 0.5) * 25.0
    if item.get("finding_type") == "vulnerability":
        score += 10.0
    if item.get("requires_chaining"):
        score -= 5.0
    text = f"{item.get('title')} {item.get('evidence')} {item.get('check')}".lower()
    if any(marker in text for marker in ("pii", "admin", "account takeover", "token")):
        score += 8.0
    if context.get("validated"):
        score += 12.0
    if context.get("false_positive"):
        score -= 40.0
    return round(max(0.0, min(100.0, score)), 2)


class FeedbackStore:
    """Small JSON feedback store for valid/false-positive labels."""

    def __init__(self, path: str) -> None:
        self.path = path

    def mark(self, finding: Finding | dict[str, Any], verdict: str, *, notes: str = "") -> None:
        """Store feedback for a finding."""
        data = self.load()
        data[_finding_key(_as_dict(finding))] = {
            "verdict": verdict,
            "notes": notes,
        }
        self.save(data)

    def lookup(self, finding: Finding | dict[str, Any]) -> Optional[dict[str, Any]]:
        """Return stored feedback for a finding, if present."""
        return self.load().get(_finding_key(_as_dict(finding)))

    def load(self) -> dict[str, Any]:
        """Load feedback data."""
        if not os.path.exists(self.path):
            return {}
        with open(self.path) as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}

    def save(self, data: dict[str, Any]) -> None:
        """Save feedback data with private permissions."""
        with open(self.path, "w") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
            f.write("\n")
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass


def _as_dict(finding: Finding | dict[str, Any]) -> dict[str, Any]:
    return finding.to_dict() if isinstance(finding, Finding) else dict(finding)


def _metric_dict(metric: ResponseMetric | dict[str, Any]) -> dict[str, Any]:
    return metric.to_dict() if isinstance(metric, ResponseMetric) else dict(metric)


def _finding_key(item: dict[str, Any]) -> str:
    metadata = item.get("metadata") if isinstance(item.get("metadata"), dict) else {}
    affected = str(metadata.get("affected") or metadata.get("url") or item.get("url") or "")
    normalized_url = _normalize_url(affected)
    raw = "|".join([
        str(item.get("check") or ""),
        str(item.get("title") or ""),
        normalized_url,
        _normalize_text(str(item.get("evidence") or ""))[:240],
    ])
    return hashlib.sha1(raw.encode("utf-8")).hexdigest()


def _normalize_url(value: str) -> str:
    parsed = urlparse(value if "://" in value else f"https://{value}")
    if not parsed.netloc:
        return value
    path = re.sub(r"/\d+", "/:id", parsed.path)
    return f"{parsed.netloc}{path}"


def _normalize_text(value: str) -> str:
    value = re.sub(r"\d+", "0", value.lower())
    value = re.sub(r"[a-f0-9]{16,}", "hex", value)
    return " ".join(value.split())

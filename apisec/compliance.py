"""Compliance, safe-harbor, budget, and adaptive rate helpers."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import json
import os
import time
from typing import Any, Iterable, Optional
from urllib.parse import urlparse


SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


@dataclass
class RequestLogEntry:
    """Structured record of one HTTP request/response observation."""

    method: str
    url: str
    status_code: int
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    request_headers: dict[str, str] = field(default_factory=dict)
    response_headers: dict[str, str] = field(default_factory=dict)
    purpose: str = "audit"
    duration_ms: Optional[float] = None

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable log entry."""
        return asdict(self)


@dataclass
class ComplianceIssue:
    """One safe-harbor compliance issue."""

    severity: str
    message: str
    action: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable issue."""
        return asdict(self)


class StructuredRequestLogger:
    """Append-only JSONL request logger with private permissions."""

    def __init__(self, path: str) -> None:
        self.path = path
        parent = os.path.dirname(os.path.abspath(path))
        if parent:
            os.makedirs(parent, exist_ok=True)

    def append(self, entry: RequestLogEntry) -> None:
        """Append one request log entry."""
        with open(self.path, "a") as f:
            f.write(json.dumps(entry.to_dict(), ensure_ascii=False) + "\n")
        _chmod_private(self.path)


class BudgetTracker:
    """Track request budgets and 80 percent warnings."""

    def __init__(self, budget: int) -> None:
        self.budget = max(0, int(budget))
        self.used = 0

    def consume(self, amount: int = 1) -> dict[str, Any]:
        """Consume request budget and return current state."""
        self.used += max(0, int(amount))
        return self.status()

    def status(self) -> dict[str, Any]:
        """Return budget status."""
        percent = (self.used / self.budget) if self.budget else 1.0
        return {
            "budget": self.budget,
            "used": self.used,
            "remaining": max(0, self.budget - self.used),
            "percent_used": round(percent, 4),
            "warn_80_percent": self.budget > 0 and percent >= 0.8,
            "exhausted": self.budget > 0 and self.used >= self.budget,
        }


class AdaptiveRateState:
    """Simple adaptive rate state that reacts to 403/429 responses."""

    def __init__(self, base_rate_limit: float = 5.0) -> None:
        self.base_rate_limit = max(0.1, float(base_rate_limit))
        self.current_rate_limit = self.base_rate_limit
        self.backoff_until = 0.0
        self.events: list[dict[str, Any]] = []

    def record_response(self, status_code: int, headers: Optional[dict[str, str]] = None) -> dict[str, Any]:
        """Update rate state from a response."""
        headers = headers or {}
        if status_code == 429:
            retry_after = _retry_after_seconds(headers.get("Retry-After"))
            self.current_rate_limit = max(0.2, self.current_rate_limit / 2)
            self.backoff_until = time.time() + retry_after
            self.events.append({"status": 429, "retry_after": retry_after})
        elif status_code == 403:
            self.current_rate_limit = max(0.2, self.current_rate_limit * 0.75)
            self.events.append({"status": 403, "action": "reduced-rate"})
        elif 200 <= status_code < 400 and self.current_rate_limit < self.base_rate_limit:
            self.current_rate_limit = min(self.base_rate_limit, self.current_rate_limit + 0.25)
        return self.status()

    def status(self) -> dict[str, Any]:
        """Return adaptive rate state."""
        return {
            "base_rate_limit": self.base_rate_limit,
            "current_rate_limit": round(self.current_rate_limit, 3),
            "backoff_seconds_remaining": max(0, round(self.backoff_until - time.time(), 3)),
            "events": self.events[-20:],
        }


def check_safe_harbor(
    target: str,
    actions: Iterable[dict[str, Any]],
    *,
    scope_domains: Iterable[str],
    authorization_confirmed: bool,
    default_rate_limit: float = 5.0,
    request_budget: int = 1000,
) -> dict[str, Any]:
    """Check whether planned actions fit conservative bug bounty safe-harbor rules."""
    issues: list[ComplianceIssue] = []
    domains = {domain.lower().strip() for domain in scope_domains if domain}
    if not authorization_confirmed:
        issues.append(ComplianceIssue("critical", "Authorization confirmation is missing."))
    if default_rate_limit > 10:
        issues.append(ComplianceIssue("medium", "Rate limit is high for bug bounty defaults."))
    if request_budget > 50_000:
        issues.append(ComplianceIssue("medium", "Request budget is unusually high."))
    target_host = _host(target)
    if domains and not _in_domains(target_host, domains):
        issues.append(ComplianceIssue("critical", f"Target host {target_host} is outside configured scope."))
    for action in actions:
        method = str(action.get("method") or "GET").upper()
        url = str(action.get("url") or action.get("target") or target)
        host = _host(url)
        if domains and not _in_domains(host, domains):
            issues.append(ComplianceIssue("critical", f"Action host {host} is outside configured scope.", action))
        if method not in SAFE_METHODS and not action.get("state_change_confirmed"):
            issues.append(ComplianceIssue("high", f"{method} action needs explicit state-change confirmation.", action))
        if action.get("destructive") and not action.get("destructive_confirmed"):
            issues.append(ComplianceIssue("critical", "Destructive action is not confirmed.", action))
    return {
        "kind": "safe-harbor-compliance",
        "target": target,
        "authorized": authorization_confirmed,
        "scope_domains": sorted(domains),
        "issues": [issue.to_dict() for issue in issues],
        "allowed": not any(issue.severity in {"critical", "high"} for issue in issues),
        "defaults": {
            "rate_limit": default_rate_limit,
            "request_budget": request_budget,
        },
    }


def _host(url: str) -> str:
    parsed = urlparse(url if "://" in url else f"https://{url}")
    return (parsed.hostname or "").lower()


def _in_domains(host: str, domains: set[str]) -> bool:
    return any(host == domain or host.endswith("." + domain) for domain in domains)


def _retry_after_seconds(value: Optional[str]) -> int:
    try:
        return max(1, min(3600, int(str(value or "30"))))
    except ValueError:
        return 30


def _chmod_private(path: str) -> None:
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass

"""Safe HTTP client wrapper used by scanners and API tests."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional

import requests

from apisec.exceptions import SafetyStop, TargetUnavailable
from apisec.safety import RateLimitPolicy, SafetyMonitor
from apisec.scope import ScopePolicy


@dataclass
class HttpClientConfig:
    timeout: float = 10.0
    max_redirects: int = 5
    verify_tls: bool = True
    rate_limit: RateLimitPolicy = field(default_factory=RateLimitPolicy)
    scope: Optional[ScopePolicy] = None
    budget_key: str = "http"


@dataclass
class HttpResult:
    response: Optional[requests.Response]
    attempts: int
    redirects: list[str] = field(default_factory=list)
    error: Optional[str] = None
    safety_observations: list[str] = field(default_factory=list)


class SafeHttpClient:
    """Requests session with bounded retries, redirects, and safety stops."""

    def __init__(self, config: Optional[HttpClientConfig] = None,
                 *, user_agent: str = "apisec/0.2 (authorized testing)") -> None:
        self.config = config or HttpClientConfig()
        self.session = requests.Session()
        self.session.max_redirects = self.config.max_redirects
        self.session.headers.update({
            "User-Agent": user_agent,
            "Accept": "application/json,text/html;q=0.9,*/*;q=0.8",
        })
        self.monitor = SafetyMonitor(self.config.rate_limit)

    def request(self, method: str, url: str, **kwargs: Any) -> HttpResult:
        attempts = 0
        last_error: Optional[str] = None
        total = self.config.rate_limit.max_retries + 1
        safety_ignore_statuses = set(kwargs.pop("safety_ignore_statuses", set()) or set())
        for attempt in range(total):
            attempts += 1
            if self.config.scope is not None:
                self.config.scope.check_request(url, self.config.budget_key)
            self.monitor.wait(attempt)
            try:
                response = self.session.request(
                    method,
                    url,
                    timeout=kwargs.pop("timeout", self.config.timeout),
                    allow_redirects=kwargs.pop("allow_redirects", True),
                    verify=kwargs.pop("verify", self.config.verify_tls),
                    **kwargs,
                )
                if response.status_code not in safety_ignore_statuses:
                    self.monitor.observe_response(response)
                redirects = [r.url for r in response.history]
                return HttpResult(
                    response=response,
                    attempts=attempts,
                    redirects=redirects,
                    safety_observations=[
                        f"{o.kind}: {o.evidence}" for o in self.monitor.observations
                    ],
                )
            except SafetyStop:
                raise
            except requests.RequestException as exc:
                last_error = f"{exc.__class__.__name__}: {exc}"
        return HttpResult(response=None, attempts=attempts, error=last_error)

    def get_or_raise(self, url: str, **kwargs: Any) -> requests.Response:
        result = self.request("GET", url, **kwargs)
        if result.response is None:
            raise TargetUnavailable(result.error or f"Could not reach {url}")
        return result.response

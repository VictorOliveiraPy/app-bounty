"""Scan profiles define permitted behavior, not just check lists."""
from __future__ import annotations

from dataclasses import dataclass, field

from apisec.safety import RateLimitPolicy


@dataclass(frozen=True)
class ScanProfile:
    name: str
    description: str
    web_checks: tuple[str, ...]
    allow_live_api: bool = False
    allow_state_change: bool = False
    allow_auth_context: bool = False
    rate_limit: RateLimitPolicy = field(default_factory=RateLimitPolicy)


PROFILES = {
    "passive": ScanProfile(
        name="passive",
        description="Minimal one-response review; no active probes beyond GET.",
        web_checks=("headers", "cookies", "tls", "content"),
        rate_limit=RateLimitPolicy(delay_seconds=0.8, jitter_seconds=0.4, max_retries=0),
    ),
    "low-noise": ScanProfile(
        name="low-noise",
        description="Default authorized web review with bounded CORS/method probes.",
        web_checks=("headers", "cookies", "cors", "tls", "content", "cache", "methods", "debug"),
        rate_limit=RateLimitPolicy(delay_seconds=0.75, jitter_seconds=0.35, max_retries=1),
    ),
    "auth-review": ScanProfile(
        name="auth-review",
        description="Manual-first authenticated review profile; no destructive actions.",
        web_checks=("headers", "cookies", "cors", "tls", "content", "cache", "debug"),
        allow_auth_context=True,
        rate_limit=RateLimitPolicy(delay_seconds=1.2, jitter_seconds=0.5, max_retries=1),
    ),
    "api-bac": ScanProfile(
        name="api-bac",
        description="API/BAC dry-run-first profile with strict safety stops.",
        web_checks=("headers", "cors", "tls", "content", "debug"),
        allow_live_api=True,
        allow_auth_context=True,
        allow_state_change=False,
        rate_limit=RateLimitPolicy(delay_seconds=3.0, jitter_seconds=0.75, max_retries=0),
    ),
}


def get_profile(name: str) -> ScanProfile:
    try:
        return PROFILES[name]
    except KeyError as exc:
        known = ", ".join(sorted(PROFILES))
        raise ValueError(f"Unknown profile {name!r}. Known profiles: {known}") from exc

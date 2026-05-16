"""Operational safety controls for low-noise authorized testing."""
from __future__ import annotations

import random
import time
from dataclasses import dataclass, field
from typing import Optional

import requests

from apisec.exceptions import SafetyStop


WAF_HEADERS = (
    "cf-ray",
    "cf-cache-status",
    "x-sucuri-id",
    "x-sucuri-cache",
    "x-akamai-transformed",
    "x-amz-cf-id",
    "x-cdn",
    "x-cache",
    "x-served-by",
    "x-fastly-request-id",
    "x-firewall",
    "x-waf",
)

CDN_HINTS = (
    "cloudflare",
    "akamai",
    "fastly",
    "sucuri",
    "cloudfront",
    "incapsula",
    "imperva",
    "edgecast",
)

CAPTCHA_MARKERS = (
    "captcha",
    "g-recaptcha",
    "hcaptcha",
    "cf-challenge",
    "challenge-platform",
)


@dataclass
class RateLimitPolicy:
    delay_seconds: float = 0.75
    jitter_seconds: float = 0.35
    max_retries: int = 1
    backoff_factor: float = 1.5
    stop_on_429: bool = True
    stop_on_5xx: bool = True
    stop_on_waf: bool = False
    stop_on_captcha: bool = True
    max_consecutive_5xx: int = 2


@dataclass
class SafetyObservation:
    kind: str
    evidence: str
    should_stop: bool = False


@dataclass
class SafetyMonitor:
    policy: RateLimitPolicy = field(default_factory=RateLimitPolicy)
    consecutive_5xx: int = 0
    observations: list[SafetyObservation] = field(default_factory=list)

    def wait(self, attempt: int = 0) -> None:
        delay = self.policy.delay_seconds
        if attempt:
            delay *= self.policy.backoff_factor ** attempt
        delay += random.uniform(0, self.policy.jitter_seconds)
        if delay > 0:
            time.sleep(delay)

    def observe_response(self, response: requests.Response) -> None:
        if response.status_code == 429:
            retry_after = response.headers.get("Retry-After", "?")
            obs = SafetyObservation(
                "rate-limit",
                f"HTTP 429 received from {response.url}; Retry-After={retry_after}",
                should_stop=self.policy.stop_on_429,
            )
            self._record(obs)

        if response.status_code >= 500:
            self.consecutive_5xx += 1
            if self.policy.stop_on_5xx:
                self._record(SafetyObservation(
                    "server-error",
                    f"HTTP {response.status_code} received from {response.url}",
                    should_stop=True,
                ))
            elif self.consecutive_5xx >= self.policy.max_consecutive_5xx:
                self._record(SafetyObservation(
                    "repeated-5xx",
                    f"{self.consecutive_5xx} consecutive 5xx responses observed",
                    should_stop=True,
                ))
        else:
            self.consecutive_5xx = 0

        waf = detect_waf_or_cdn(response)
        if waf:
            self._record(SafetyObservation(
                "waf-cdn",
                waf,
                should_stop=self.policy.stop_on_waf,
            ))

        captcha = detect_captcha(response)
        if captcha:
            self._record(SafetyObservation(
                "captcha",
                captcha,
                should_stop=self.policy.stop_on_captcha,
            ))

    def _record(self, observation: SafetyObservation) -> None:
        self.observations.append(observation)
        if observation.should_stop:
            raise SafetyStop(observation.evidence)


def detect_waf_or_cdn(response: requests.Response) -> Optional[str]:
    headers = {k.lower(): v for k, v in response.headers.items()}
    hits = []
    for header in WAF_HEADERS:
        if header in headers:
            hits.append(f"{header}: {headers[header]}")
    server = headers.get("server", "")
    via = headers.get("via", "")
    joined = f"{server} {via}".lower()
    for marker in CDN_HINTS:
        if marker in joined:
            hits.append(f"server/via hint: {marker}")
    if hits:
        return "; ".join(hits[:4])
    return None


def detect_captcha(response: requests.Response) -> Optional[str]:
    ctype = response.headers.get("content-type", "")
    if "text" not in ctype and "html" not in ctype and "json" not in ctype:
        return None
    body = response.text[:5000].lower()
    for marker in CAPTCHA_MARKERS:
        if marker in body:
            return f"Captcha/challenge marker observed: {marker}"
    return None

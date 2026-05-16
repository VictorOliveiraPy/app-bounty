"""Passive technology fingerprinting for authorized audits."""
from __future__ import annotations

from dataclasses import asdict, dataclass
import re
from typing import Iterable

from apisec.findings import (
    CATEGORY_INFORMATIONAL,
    CONFIDENCE_HIGH,
    EXPLOITABILITY_NONE,
    FINDING_TYPE_INFO,
    Finding,
    make_finding,
)


SIGNATURES: dict[str, list[str]] = {
    "Django": [r"csrftoken=", r"__admin_media_prefix__", r"window\.__djangoDebug"],
    "Laravel": [r"laravel_session", r"XSRF-TOKEN", r"Livewire"],
    "WordPress": [r"wp-content", r"wp-includes", r'generator["\']?\s+content=["\']WordPress'],
    "React": [r"_reactRootContainer", r"data-reactroot", r"__REACT_DEVTOOLS_GLOBAL_HOOK__"],
    "Next.js": [r"__NEXT_DATA__", r"_next/static", r"next/dist"],
    "Vue": [r"data-v-", r"__VUE__", r"vue-router"],
    "Angular": [r"ng-version", r"ng-app", r"angular\.js"],
    "jQuery": [r"jquery(?:-|\.)(\d+\.\d+\.\d+)", r"jQuery\.fn\.jquery"],
    "Bootstrap": [r"bootstrap(?:\.bundle)?(?:\.min)?\.js", r"bootstrap(?:\.min)?\.css"],
    "Express": [r"X-Powered-By:\s*Express"],
    "Cloudflare": [r"cf-ray:", r"cf-cache-status:", r"server:\s*cloudflare"],
}

VERSION_PATTERNS: dict[str, list[str]] = {
    "WordPress": [r"wp-includes/js/wp-emoji-release\.min\.js\?ver=([0-9.]+)", r"WordPress\s*([0-9.]+)"],
    "jQuery": [r"jquery(?:-|\.)([0-9]+\.[0-9]+(?:\.[0-9]+)?)"],
    "Bootstrap": [r"bootstrap(?:\.bundle)?(?:-|\.)([0-9]+\.[0-9]+(?:\.[0-9]+)?)"],
    "Angular": [r"ng-version=[\"']([^\"']+)"],
    "Next.js": [r"_next/static/([^/]+)/"],
}


@dataclass(frozen=True)
class TechFingerprint:
    """A passively detected technology fingerprint."""

    name: str
    evidence: str
    source: str
    version: str = ""
    confidence: str = "medium"

    def to_dict(self) -> dict:
        return asdict(self)


def detect_technologies(headers: dict[str, str], html: str,
                        js_urls: Iterable[str] = ()) -> list[TechFingerprint]:
    """Detect technologies from response headers, HTML, and script URLs."""
    header_text = "\n".join(f"{k}: {v}" for k, v in headers.items())
    js_text = "\n".join(js_urls)
    haystacks = {
        "headers": header_text,
        "html": html[:500_000],
        "javascript-url": js_text,
    }
    out: list[TechFingerprint] = []
    seen: set[str] = set()
    for name, patterns in SIGNATURES.items():
        for source, text in haystacks.items():
            for pattern in patterns:
                match = re.search(pattern, text, flags=re.IGNORECASE)
                if not match:
                    continue
                if name in seen:
                    break
                seen.add(name)
                out.append(TechFingerprint(
                    name=name,
                    evidence=_snippet(text, match.start(), match.end()),
                    source=source,
                    version=_extract_version(name, "\n".join(haystacks.values())),
                    confidence="high" if source == "headers" else "medium",
                ))
                break
            if name in seen:
                break
    return out


def findings_from_fingerprints(fingerprints: list[TechFingerprint]) -> list[Finding]:
    """Convert technology fingerprints into informational findings."""
    if not fingerprints:
        return []
    evidence = "; ".join(
        f"{fp.name}{' ' + fp.version if fp.version else ''} via {fp.source}"
        for fp in fingerprints[:12]
    )
    return [make_finding(
        check="fingerprint",
        severity="info",
        title="Passive technology fingerprints detected",
        evidence=evidence,
        recommendation="Use this as context for manual CVE and hardening review; do not report fingerprints alone.",
        category=CATEGORY_INFORMATIONAL,
        confidence=CONFIDENCE_HIGH,
        confidence_score=0.85,
        exploitability=EXPLOITABILITY_NONE,
        finding_type=FINDING_TYPE_INFO,
        metadata={"technologies": [fp.to_dict() for fp in fingerprints]},
    )]


def _extract_version(name: str, text: str) -> str:
    for pattern in VERSION_PATTERNS.get(name, []):
        match = re.search(pattern, text, flags=re.IGNORECASE)
        if match:
            return match.group(1)[:80]
    return ""


def _snippet(text: str, start: int, end: int) -> str:
    lo = max(0, start - 40)
    hi = min(len(text), end + 40)
    return " ".join(text[lo:hi].split())[:180]

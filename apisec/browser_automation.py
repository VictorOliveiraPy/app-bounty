"""Browser automation planning and static DOM security analysis."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
import importlib.util
import os
import re
from typing import Any, Optional
from urllib.parse import urlparse

try:
    from bs4 import BeautifulSoup
except ModuleNotFoundError:  # pragma: no cover - exercised when optional dep is absent
    BeautifulSoup = None

from apisec.findings import (
    CATEGORY_CHAINING,
    CONFIDENCE_HIGH,
    CONFIDENCE_MEDIUM,
    EXPLOITABILITY_CONDITIONAL,
    FINDING_TYPE_OBSERVATION,
    Finding,
    make_finding,
)


DANGEROUS_HANDLER_RE = re.compile(
    r"(?i)\b(eval|Function|document\.write|innerHTML|outerHTML|location\.(href|assign|replace)|setTimeout\s*\(\s*['\"`])"
)
WEBSOCKET_RE = re.compile(r"(?i)new\s+WebSocket\s*\(\s*([^)]+)\)")
REQUEST_RE = re.compile(r"(?i)\b(fetch|XMLHttpRequest|sendBeacon|axios\.(get|post|put|patch|delete))\b")


@dataclass
class DOMObservation:
    """Static browser/DOM security observation."""

    kind: str
    evidence: str
    severity: str = "medium"
    confidence: str = "medium"
    line: int = 0
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable observation."""
        return asdict(self)


def playwright_available() -> bool:
    """Return True when Playwright is importable in the current environment."""
    return importlib.util.find_spec("playwright") is not None


def selenium_available() -> bool:
    """Return True when Selenium is importable in the current environment."""
    return importlib.util.find_spec("selenium") is not None


def build_browser_crawl_plan(
    target: str,
    *,
    login_url: Optional[str] = None,
    auth_token: Optional[str] = None,
    max_pages: int = 50,
    screenshots: bool = False,
) -> dict[str, Any]:
    """Build a state-aware browser crawl plan without launching a browser."""
    steps = [
        {"step": "open_target", "url": target},
        {"step": "record_network", "capture": ["request", "response", "websocket"]},
        {"step": "crawl_links", "max_pages": int(max_pages)},
        {"step": "analyze_dom", "checks": ["event_handlers", "shadow_dom", "websockets"]},
    ]
    if login_url:
        steps.insert(1, {"step": "login", "url": login_url, "mode": "manual-or-token"})
    if auth_token:
        steps.insert(1, {"step": "inject_auth_header", "header": "Authorization", "value": "***REDACTED***"})
    if screenshots:
        steps.append({"step": "screenshot_critical_findings", "enabled": True})
    return {
        "kind": "browser-automation-plan",
        "target": target,
        "playwright_available": playwright_available(),
        "selenium_available": selenium_available(),
        "requires_optional_dependency": not playwright_available(),
        "steps": steps,
        "safety": {
            "state_changing_forms": "do-not-submit-without-explicit-confirmation",
            "max_pages": int(max_pages),
        },
    }


async def run_playwright_crawl(
    target: str,
    *,
    auth_token: Optional[str] = None,
    max_pages: int = 20,
    screenshots_dir: Optional[str] = None,
    timeout_ms: int = 15_000,
) -> dict[str, Any]:
    """Run an optional Playwright crawl when Playwright is installed.

    The crawler visits same-origin links only, records network metadata, does
    not submit forms, and does not click buttons. It is intended for authorized
    SPA discovery after the tester has confirmed scope.
    """
    if not playwright_available():
        raise RuntimeError("Playwright is not installed. Install playwright to run browser automation.")
    from playwright.async_api import async_playwright

    origin = _origin(target)
    requests: list[dict[str, Any]] = []
    responses: list[dict[str, Any]] = []
    websockets: list[str] = []
    dom_analyses: list[dict[str, Any]] = []
    screenshots: list[str] = []
    visited: set[str] = set()

    async with async_playwright() as pw:
        browser = await pw.chromium.launch(headless=True)
        headers = {"Authorization": auth_token} if auth_token else None
        context = await browser.new_context(extra_http_headers=headers)
        page = await context.new_page()
        page.on("request", lambda request: requests.append({
            "method": request.method,
            "url": request.url,
            "resource_type": request.resource_type,
        }))
        page.on("response", lambda response: responses.append({
            "url": response.url,
            "status": response.status,
        }))
        page.on("websocket", lambda ws: websockets.append(ws.url))

        queue = [target]
        while queue and len(visited) < max_pages:
            url = queue.pop(0)
            if url in visited or _origin(url) != origin:
                continue
            visited.add(url)
            await page.goto(url, wait_until="domcontentloaded", timeout=timeout_ms)
            html = await page.content()
            dom_analyses.append(analyze_dom_snapshot(html, source_url=url))
            if screenshots_dir:
                os.makedirs(screenshots_dir, exist_ok=True)
                shot = os.path.join(screenshots_dir, f"page-{len(visited)}.png")
                await page.screenshot(path=shot, full_page=True)
                screenshots.append(shot)
            links = await page.eval_on_selector_all("a[href]", "els => els.map(e => e.href)")
            for link in links:
                if isinstance(link, str) and _origin(link) == origin and link not in visited:
                    queue.append(link)
        await browser.close()

    return {
        "kind": "playwright-crawl-result",
        "target": target,
        "visited": sorted(visited),
        "requests": requests,
        "responses": responses,
        "websockets": sorted(set(websockets)),
        "dom_analyses": dom_analyses,
        "screenshots": screenshots,
        "summary": {
            "pages": len(visited),
            "requests": len(requests),
            "responses": len(responses),
            "websockets": len(set(websockets)),
            "dom_observations": sum((item.get("summary") or {}).get("observation_count", 0) for item in dom_analyses),
        },
    }


def analyze_dom_snapshot(html: str, *, source_url: str = "") -> dict[str, Any]:
    """Analyze an HTML/DOM snapshot for dangerous client-side patterns."""
    observations: list[DOMObservation] = []
    scripts = ""
    if BeautifulSoup is not None:
        soup = BeautifulSoup(html or "", "html.parser")
        for element in soup.find_all(True):
            for attr, value in element.attrs.items():
                attr_name = str(attr).lower()
                if not attr_name.startswith("on"):
                    continue
                attr_value = " ".join(value) if isinstance(value, list) else str(value)
                if DANGEROUS_HANDLER_RE.search(attr_value):
                    observations.append(DOMObservation(
                        kind="dangerous-event-handler",
                        severity="medium",
                        confidence="high",
                        evidence=f"<{element.name} {attr_name}={attr_value[:160]!r}>",
                        metadata={"attribute": attr_name, "tag": element.name},
                    ))
        scripts = "\n".join(script.get_text("\n") for script in soup.find_all("script"))
    else:
        observations.extend(_fallback_event_handler_observations(html or ""))
        scripts = "\n".join(
            match.group(1)
            for match in re.finditer(r"(?is)<script[^>]*>(.*?)</script>", html or "")
        )
    for match in WEBSOCKET_RE.finditer(scripts):
        observations.append(DOMObservation(
            kind="websocket-construction",
            severity="info",
            confidence="medium",
            evidence=match.group(0)[:180],
            metadata={"argument": match.group(1)[:120]},
        ))
    if "attachShadow(" in scripts or "attachShadow (" in scripts:
        observations.append(DOMObservation(
            kind="shadow-dom-present",
            severity="info",
            confidence="high",
            evidence="attachShadow() found in inline scripts",
        ))
    request_count = len(REQUEST_RE.findall(scripts))
    result = {
        "kind": "dom-snapshot-analysis",
        "source_url": source_url,
        "observations": [item.to_dict() for item in observations],
        "summary": {
            "observation_count": len(observations),
            "dangerous_event_handlers": sum(1 for item in observations if item.kind == "dangerous-event-handler"),
            "websocket_mentions": sum(1 for item in observations if item.kind == "websocket-construction"),
            "request_api_mentions": request_count,
        },
    }
    return result


def _fallback_event_handler_observations(html: str) -> list[DOMObservation]:
    observations: list[DOMObservation] = []
    tag_re = re.compile(r"(?is)<(?P<tag>[a-z0-9:-]+)\b(?P<attrs>[^>]*)>")
    attr_re = re.compile(r"""(?is)\s(?P<name>on[a-z0-9_-]+)\s*=\s*(?P<quote>['"])(?P<value>.*?)(?P=quote)""")
    for tag_match in tag_re.finditer(html):
        tag = tag_match.group("tag")
        attrs = tag_match.group("attrs")
        for attr_match in attr_re.finditer(attrs):
            value = attr_match.group("value")
            if DANGEROUS_HANDLER_RE.search(value):
                observations.append(DOMObservation(
                    kind="dangerous-event-handler",
                    severity="medium",
                    confidence="high",
                    evidence=f"<{tag} {attr_match.group('name')}={value[:160]!r}>",
                    metadata={"attribute": attr_match.group("name").lower(), "tag": tag},
                ))
    return observations


def findings_from_dom_analysis(analysis: dict[str, Any]) -> list[Finding]:
    """Convert high-confidence DOM observations into review findings."""
    findings: list[Finding] = []
    for item in analysis.get("observations") or []:
        if item.get("kind") != "dangerous-event-handler":
            continue
        findings.append(make_finding(
            check="browser-dom",
            severity=item.get("severity", "medium"),
            title="Dangerous inline event handler requires browser validation",
            evidence=f"{analysis.get('source_url') or 'DOM snapshot'}: {item.get('evidence')}",
            recommendation="Replace inline handlers with safe listeners and sanitize any user-controlled values before DOM insertion.",
            category=CATEGORY_CHAINING,
            confidence=CONFIDENCE_HIGH if item.get("confidence") == "high" else CONFIDENCE_MEDIUM,
            confidence_score=0.82,
            exploitability=EXPLOITABILITY_CONDITIONAL,
            finding_type=FINDING_TYPE_OBSERVATION,
            cwe=["CWE-79"],
            metadata=item,
        ))
    return findings


def _origin(url: str) -> str:
    parsed = urlparse(url if "://" in url else f"https://{url}")
    return f"{parsed.scheme}://{parsed.netloc}".lower()

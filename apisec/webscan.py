"""Small, safe web-target scanner for interactive use.

This module intentionally sticks to low-noise checks: one homepage request,
one CORS probe, and one TLS handshake when applicable. It does not fuzz,
brute-force, crawl deeply, or exploit findings.
"""
from __future__ import annotations

import html
import ipaddress
import json
import os
import re
import socket
import ssl
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from http.cookies import SimpleCookie
from html.parser import HTMLParser
from typing import Iterable, Optional
from urllib.parse import urljoin, urlparse, urlunparse

import requests

from apisec.exceptions import SafetyStop
from apisec.findings import (
    CATEGORY_CHAINING,
    CATEGORY_EXPLOITABLE,
    CATEGORY_HARDENING,
    CATEGORY_INFORMATIONAL,
    CONFIDENCE_HIGH,
    CONFIDENCE_LOW,
    CONFIDENCE_MEDIUM,
    EXPLOITABILITY_CONDITIONAL,
    EXPLOITABILITY_NONE,
    EXPLOITABILITY_PRACTICAL,
    EXPLOITABILITY_THEORETICAL,
    Finding,
    make_finding,
    sort_findings,
)
from apisec.http_client import HttpClientConfig, SafeHttpClient
from apisec.profiles import get_profile
from apisec.redaction import redact
from apisec.report_i18n import (
    category_explanation,
    confidence_explanation,
    severity_explanation,
    severity_guide_rows,
    severity_label,
)
from apisec.safety import RateLimitPolicy, detect_waf_or_cdn
from apisec.scope import ScopePolicy
from apisec.sqli import probe_sql_injection
from apisec.taxonomy import HEADER_MAPPINGS


CHECK_CHOICES = ("all", "headers", "cookies", "cors", "tls", "content",
                 "cache", "methods", "debug", "sqli")
DEFAULT_CHECKS = ("headers", "cookies", "cors", "tls", "content",
                  "cache", "methods", "debug", "sqli")
EVIL_ORIGIN = "https://evil.example"
SECRET_COMMENT_RE = re.compile(
    r"(?i)(api[_-]?key|access[_-]?token|refresh[_-]?token|bearer\s+|password|passwd|secret|private[_ -]?key|aws_access_key)"
)


@dataclass
class ScanResult:
    target: str
    final_url: Optional[str]
    status_code: Optional[int]
    checked_at: str
    profile: str
    checks_run: list[str]
    findings: list[Finding]
    notes: list[str]
    redirects: list[str] = field(default_factory=list)
    safety_observations: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        data = asdict(self)
        data["findings"] = [f.to_dict() for f in self.findings]
        return data


def expand_checks(checks: Optional[Iterable[str]]) -> list[str]:
    selected = list(checks or [])
    if not selected or "all" in selected:
        return list(DEFAULT_CHECKS)
    out: list[str] = []
    for item in selected:
        if item not in CHECK_CHOICES:
            raise ValueError(f"Unknown check: {item}")
        if item != "all" and item not in out:
            out.append(item)
    return out


def normalize_target(raw: str, *, prefer_https: bool = True) -> list[str]:
    """Return candidate URLs for a user-provided target string."""
    target = raw.strip()
    if not target:
        raise ValueError("Target cannot be empty.")

    if "://" in target:
        return [_normalize_url(target)]

    host_hint = urlparse(f"//{target}").hostname
    if _is_loopback_host(host_hint):
        prefer_https = False
    first = "https" if prefer_https else "http"
    second = "http" if prefer_https else "https"
    return [_normalize_url(f"{first}://{target}"),
            _normalize_url(f"{second}://{target}")]


def _normalize_url(url: str) -> str:
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"}:
        raise ValueError("Target must use http:// or https://.")
    path = parsed.path or "/"
    return urlunparse((parsed.scheme, parsed.netloc, path, "", parsed.query, ""))


def run_web_scan(target: str, checks: Optional[Iterable[str]] = None,
                 *, timeout: float = 10.0,
                 profile_name: str = "low-noise",
                 rate_limit: Optional[RateLimitPolicy] = None,
                 scope: Optional[ScopePolicy] = None) -> ScanResult:
    profile = get_profile(profile_name)
    checks_run = expand_checks(checks or profile.web_checks)
    client = SafeHttpClient(
        HttpClientConfig(
            timeout=timeout,
            max_redirects=5,
            rate_limit=rate_limit or profile.rate_limit,
            scope=scope,
            budget_key="web_scan",
        ),
        user_agent="apisec-webscan/0.2 (authorized low-noise testing)",
    )
    notes: list[str] = []
    findings: list[Finding] = []
    response: Optional[requests.Response] = None
    final_url: Optional[str] = None
    status_code: Optional[int] = None
    redirects: list[str] = []
    safety_observations: list[str] = []

    candidates = normalize_target(target)
    for idx, candidate in enumerate(candidates):
        try:
            result = client.request("GET", candidate)
            response = result.response
            safety_observations.extend(result.safety_observations)
            redirects.extend(result.redirects)
            if response is None:
                raise requests.RequestException(result.error or "no response")
            final_url = response.url
            status_code = response.status_code
            if idx > 0:
                notes.append(f"HTTPS candidate failed; scanned fallback {candidate}.")
            break
        except SafetyStop as exc:
            findings.append(_safety_stop_finding(exc))
            return _result(target, None, None, checks_run, findings, notes,
                           profile_name, redirects, safety_observations)
        except requests.RequestException as exc:
            notes.append(f"Could not fetch {candidate}: {exc.__class__.__name__}: {exc}")

    if response is None:
        findings.append(make_finding(
            check="reachability",
            severity="high",
            title="Target was not reachable",
            evidence="; ".join(notes[-2:]) or "No HTTP response received.",
            recommendation="Confirm DNS, port, scheme, VPN, and that the target is in scope.",
            category=CATEGORY_INFORMATIONAL,
            confidence=CONFIDENCE_HIGH,
            confidence_score=0.95,
            exploitability=EXPLOITABILITY_NONE,
        ))
        return _result(target, None, None, checks_run, findings, notes,
                       profile_name, redirects, safety_observations)

    parsed = urlparse(final_url or candidates[0])
    if parsed.scheme != "https" and not _is_loopback_host(parsed.hostname):
        findings.append(make_finding(
            check="tls",
            severity="medium",
            title="Target is being served over HTTP",
            evidence=f"Final URL: {final_url}",
            recommendation="Serve the site over HTTPS and redirect HTTP traffic to HTTPS.",
            category=CATEGORY_HARDENING,
            confidence=CONFIDENCE_HIGH,
            confidence_score=0.95,
            exploitability=EXPLOITABILITY_THEORETICAL,
            cwe=HEADER_MAPPINGS["hsts"]["cwe"],
            owasp=HEADER_MAPPINGS["hsts"]["owasp"],
            bugcrowd_vrt=HEADER_MAPPINGS["hsts"]["vrt"],
        ))

    findings.extend(check_redirects(response))
    waf = detect_waf_or_cdn(response)
    if waf:
        findings.append(make_finding(
            check="waf-cdn",
            severity="info",
            title="WAF/CDN indicators observed",
            evidence=waf,
            recommendation="Treat this as environment context, not a vulnerability.",
            category=CATEGORY_INFORMATIONAL,
            confidence=CONFIDENCE_HIGH,
            confidence_score=0.9,
            exploitability=EXPLOITABILITY_NONE,
        ))
        if any(check in checks_run for check in ("cors", "methods", "sqli")):
            notes.append("WAF/CDN detected; skipping active CORS/method/SQLi probes for low-noise safety.")
            checks_run = [check for check in checks_run if check not in {"cors", "methods", "sqli"}]

    if "headers" in checks_run:
        findings.extend(check_security_headers(response))
    if "cookies" in checks_run:
        findings.extend(check_cookies(response))
    if "cache" in checks_run:
        findings.extend(check_cache_headers(response))
    if "content" in checks_run:
        findings.extend(check_content(response))
    if "debug" in checks_run:
        findings.extend(check_debug_headers(response))
    try:
        if "cors" in checks_run:
            findings.extend(check_cors(client, final_url or candidates[0], timeout=timeout))
        if "methods" in checks_run:
            findings.extend(check_methods(client, final_url or candidates[0], timeout=timeout))
        if "sqli" in checks_run:
            sqli_result, sqli_findings = probe_sql_injection(
                client,
                [final_url or candidates[0]],
                max_tests=6,
            )
            findings.extend(sqli_findings)
            if sqli_result.tested == 0:
                notes.append("SQLi check skipped; final URL has no query parameters.")
            if sqli_result.errors:
                notes.append(f"SQLi probe errors: {'; '.join(sqli_result.errors[:3])}")
    except SafetyStop as exc:
        findings.append(_safety_stop_finding(exc))
        notes.append("Active probes stopped by safety policy; remaining checks skipped.")
        safety_observations = [
            f"{o.kind}: {o.evidence}" for o in client.monitor.observations
        ]
        return _result(target, final_url, status_code, checks_run,
                       sort_findings(findings), notes, profile_name, redirects,
                       safety_observations)
    if "tls" in checks_run:
        findings.extend(check_tls(final_url or candidates[0], timeout=timeout))

    if not findings:
        notes.append("No obvious issue found in the selected low-noise checks.")

    return _result(target, final_url, status_code, checks_run,
                   sort_findings(findings), notes, profile_name, redirects,
                   safety_observations)


def check_security_headers(response: requests.Response) -> list[Finding]:
    h = response.headers
    findings: list[Finding] = []
    final_url = response.url
    is_https = urlparse(final_url).scheme == "https"
    csp = h.get("Content-Security-Policy", "")

    if is_https and not h.get("Strict-Transport-Security"):
        findings.append(make_finding(
            check="headers",
            severity="low",
            title="Missing Strict-Transport-Security",
            evidence="Strict-Transport-Security header was not present.",
            recommendation="Add HSTS after confirming every subdomain supports HTTPS.",
            category=CATEGORY_HARDENING,
            confidence=CONFIDENCE_HIGH,
            confidence_score=0.9,
            exploitability=EXPLOITABILITY_THEORETICAL,
            cwe=HEADER_MAPPINGS["hsts"]["cwe"],
            owasp=HEADER_MAPPINGS["hsts"]["owasp"],
            bugcrowd_vrt=HEADER_MAPPINGS["hsts"]["vrt"],
            false_positive_notes="Not a reportable bug by itself for many programs.",
        ))
    elif is_https:
        findings.extend(check_hsts_strength(h.get("Strict-Transport-Security", "")))

    if not csp:
        findings.append(make_finding(
            check="headers",
            severity="low",
            title="Missing Content-Security-Policy",
            evidence="Content-Security-Policy header was not present.",
            recommendation="Add a CSP that limits script, object, frame, and base URI sources.",
            category=CATEGORY_HARDENING,
            confidence=CONFIDENCE_HIGH,
            confidence_score=0.85,
            exploitability=EXPLOITABILITY_CONDITIONAL,
            cwe=HEADER_MAPPINGS["csp"]["cwe"],
            owasp=HEADER_MAPPINGS["csp"]["owasp"],
            bugcrowd_vrt=HEADER_MAPPINGS["csp"]["vrt"],
            requires_chaining=True,
            false_positive_notes="CSP absence usually needs an injection primitive to become exploitable.",
        ))
    else:
        findings.extend(check_csp_strength(csp))

    has_frame_ancestor = "frame-ancestors" in csp.lower()
    if not h.get("X-Frame-Options") and not has_frame_ancestor:
        findings.append(make_finding(
            check="headers",
            severity="low",
            title="Missing clickjacking protection",
            evidence="No X-Frame-Options header and no CSP frame-ancestors directive.",
            recommendation="Add CSP frame-ancestors or X-Frame-Options to restrict framing.",
            category=CATEGORY_HARDENING,
            confidence=CONFIDENCE_HIGH,
            confidence_score=0.9,
            exploitability=EXPLOITABILITY_CONDITIONAL,
            cwe=HEADER_MAPPINGS["clickjacking"]["cwe"],
            owasp=HEADER_MAPPINGS["clickjacking"]["owasp"],
            bugcrowd_vrt=HEADER_MAPPINGS["clickjacking"]["vrt"],
            requires_chaining=True,
            false_positive_notes="Impact depends on whether sensitive state-changing UI can be framed.",
        ))

    if h.get("X-Content-Type-Options", "").lower() != "nosniff":
        findings.append(make_finding(
            check="headers",
            severity="low",
            title="Missing X-Content-Type-Options: nosniff",
            evidence=f"Observed value: {h.get('X-Content-Type-Options')!r}",
            recommendation="Send X-Content-Type-Options: nosniff on HTML and asset responses.",
            category=CATEGORY_HARDENING,
            confidence=CONFIDENCE_HIGH,
            confidence_score=0.9,
            exploitability=EXPLOITABILITY_THEORETICAL,
        ))

    if not h.get("Referrer-Policy"):
        findings.append(make_finding(
            check="headers",
            severity="low",
            title="Missing Referrer-Policy",
            evidence="Referrer-Policy header was not present.",
            recommendation="Set a policy such as strict-origin-when-cross-origin.",
            category=CATEGORY_HARDENING,
            confidence=CONFIDENCE_HIGH,
            confidence_score=0.9,
            exploitability=EXPLOITABILITY_THEORETICAL,
        ))

    if not h.get("Permissions-Policy"):
        findings.append(make_finding(
            check="headers",
            severity="info",
            title="Missing Permissions-Policy",
            evidence="Permissions-Policy header was not present.",
            recommendation="Disable browser features the site does not need.",
            category=CATEGORY_INFORMATIONAL,
            confidence=CONFIDENCE_HIGH,
            confidence_score=0.95,
            exploitability=EXPLOITABILITY_NONE,
        ))

    exposed = []
    for name in ("Server", "X-Powered-By"):
        value = h.get(name)
        if value:
            exposed.append(f"{name}: {value}")
    if exposed:
        findings.append(make_finding(
            check="headers",
            severity="info",
            title="Technology headers are exposed",
            evidence="; ".join(exposed),
            recommendation="Remove or reduce version-bearing technology headers where practical.",
            category=CATEGORY_INFORMATIONAL,
            confidence=CONFIDENCE_HIGH,
            confidence_score=0.95,
            exploitability=EXPLOITABILITY_NONE,
        ))

    return findings


def check_csp_strength(csp: str) -> list[Finding]:
    findings: list[Finding] = []
    lower = csp.lower()
    weak_bits = []
    if "'unsafe-inline'" in lower:
        weak_bits.append("unsafe-inline")
    if "'unsafe-eval'" in lower:
        weak_bits.append("unsafe-eval")
    script_src = _directive_value(lower, "script-src") or _directive_value(lower, "default-src")
    if script_src and ("*" in script_src or "data:" in script_src):
        weak_bits.append(f"broad script source: {script_src}")
    for required in ("object-src", "base-uri"):
        if required not in lower:
            weak_bits.append(f"missing {required}")

    if weak_bits:
        findings.append(make_finding(
            check="headers",
            severity="low",
            title="Content-Security-Policy appears permissive",
            evidence="; ".join(weak_bits),
            recommendation="Tighten script/object/base directives and avoid unsafe-inline/eval where possible.",
            category=CATEGORY_CHAINING,
            confidence=CONFIDENCE_MEDIUM,
            confidence_score=0.6,
            exploitability=EXPLOITABILITY_CONDITIONAL,
            cwe=HEADER_MAPPINGS["csp"]["cwe"],
            owasp=HEADER_MAPPINGS["csp"]["owasp"],
            bugcrowd_vrt=HEADER_MAPPINGS["csp"]["vrt"],
            false_positive_notes="A permissive CSP is usually only exploitable when paired with injection.",
        ))
    return findings


def check_hsts_strength(hsts: str) -> list[Finding]:
    findings: list[Finding] = []
    lower = hsts.lower()
    max_age = 0
    for part in lower.split(";"):
        part = part.strip()
        if part.startswith("max-age="):
            try:
                max_age = int(part.split("=", 1)[1])
            except ValueError:
                max_age = 0
    weak = []
    if max_age < 15552000:
        weak.append(f"max-age={max_age}")
    if "includesubdomains" not in lower:
        weak.append("missing includeSubDomains")
    if weak:
        findings.append(make_finding(
            check="headers",
            severity="low",
            title="Strict-Transport-Security policy is weak",
            evidence=f"{hsts!r} ({'; '.join(weak)})",
            recommendation="Use a long max-age and includeSubDomains once all subdomains support HTTPS.",
            category=CATEGORY_HARDENING,
            confidence=CONFIDENCE_MEDIUM,
            confidence_score=0.7,
            exploitability=EXPLOITABILITY_THEORETICAL,
            cwe=HEADER_MAPPINGS["hsts"]["cwe"],
            owasp=HEADER_MAPPINGS["hsts"]["owasp"],
            bugcrowd_vrt=HEADER_MAPPINGS["hsts"]["vrt"],
        ))
    return findings


def _directive_value(csp: str, directive: str) -> str:
    for part in csp.split(";"):
        part = part.strip()
        if part.startswith(directive):
            return part[len(directive):].strip()
    return ""


def check_cookies(response: requests.Response) -> list[Finding]:
    cookie_headers = _set_cookie_headers(response)
    findings: list[Finding] = []
    if not cookie_headers:
        return []

    is_https = urlparse(response.url).scheme == "https"
    for header in cookie_headers:
        jar = SimpleCookie()
        try:
            jar.load(header)
        except Exception:
            findings.append(make_finding(
                check="cookies",
                severity="low",
                title="Could not parse Set-Cookie header",
                evidence=header,
                recommendation="Review the Set-Cookie syntax manually.",
                category=CATEGORY_HARDENING,
                confidence=CONFIDENCE_LOW,
                confidence_score=0.35,
                exploitability=EXPLOITABILITY_THEORETICAL,
            ))
            continue

        for name, morsel in jar.items():
            attrs = {k.lower(): morsel[k] for k in morsel.keys() if morsel[k]}
            sensitive = _looks_sensitive_cookie(name)
            if is_https and "secure" not in attrs:
                findings.append(make_finding(
                    check="cookies",
                    severity="medium" if sensitive else "low",
                    title=f"Cookie {name} missing Secure",
                    evidence=header,
                    recommendation="Set the Secure attribute so the cookie is sent only over HTTPS.",
                    category=CATEGORY_HARDENING,
                    confidence=CONFIDENCE_HIGH,
                    confidence_score=0.85,
                    exploitability=EXPLOITABILITY_CONDITIONAL if sensitive else EXPLOITABILITY_THEORETICAL,
                    cwe=HEADER_MAPPINGS["cookies"]["cwe"],
                    owasp=HEADER_MAPPINGS["cookies"]["owasp"],
                    bugcrowd_vrt=HEADER_MAPPINGS["cookies"]["vrt"],
                ))
            if "httponly" not in attrs:
                findings.append(make_finding(
                    check="cookies",
                    severity="medium" if sensitive else "low",
                    title=f"Cookie {name} missing HttpOnly",
                    evidence=header,
                    recommendation="Set HttpOnly for session or authentication cookies.",
                    category=CATEGORY_CHAINING if sensitive else CATEGORY_HARDENING,
                    confidence=CONFIDENCE_HIGH,
                    confidence_score=0.85,
                    exploitability=EXPLOITABILITY_CONDITIONAL if sensitive else EXPLOITABILITY_THEORETICAL,
                    cwe=HEADER_MAPPINGS["cookies"]["cwe"],
                    owasp=HEADER_MAPPINGS["cookies"]["owasp"],
                    bugcrowd_vrt=HEADER_MAPPINGS["cookies"]["vrt"],
                    false_positive_notes="HttpOnly matters most for session/auth cookies and XSS chains.",
                ))
            same_site = attrs.get("samesite", "")
            if not same_site:
                findings.append(make_finding(
                    check="cookies",
                    severity="low",
                    title=f"Cookie {name} missing SameSite",
                    evidence=header,
                    recommendation="Set SameSite=Lax or SameSite=Strict unless cross-site use is required.",
                    category=CATEGORY_HARDENING,
                    confidence=CONFIDENCE_HIGH,
                    confidence_score=0.85,
                    exploitability=EXPLOITABILITY_CONDITIONAL if sensitive else EXPLOITABILITY_THEORETICAL,
                    cwe=HEADER_MAPPINGS["cookies"]["cwe"],
                    owasp=HEADER_MAPPINGS["cookies"]["owasp"],
                    bugcrowd_vrt=HEADER_MAPPINGS["cookies"]["vrt"],
                ))
            if same_site.lower() == "none" and "secure" not in attrs:
                findings.append(make_finding(
                    check="cookies",
                    severity="medium",
                    title=f"Cookie {name} uses SameSite=None without Secure",
                    evidence=header,
                    recommendation="Browsers require SameSite=None cookies to also use Secure.",
                    category=CATEGORY_HARDENING,
                    confidence=CONFIDENCE_HIGH,
                    confidence_score=0.9,
                    exploitability=EXPLOITABILITY_CONDITIONAL,
                    cwe=HEADER_MAPPINGS["cookies"]["cwe"],
                    owasp=HEADER_MAPPINGS["cookies"]["owasp"],
                    bugcrowd_vrt=HEADER_MAPPINGS["cookies"]["vrt"],
                ))

    return findings


def check_cors(client: SafeHttpClient, url: str, *, timeout: float) -> list[Finding]:
    findings: list[Finding] = []
    headers = {
        "Origin": EVIL_ORIGIN,
        "Access-Control-Request-Method": "GET",
    }
    responses: list[requests.Response] = []
    for method in ("OPTIONS", "GET"):
        request_headers = headers if method == "OPTIONS" else {"Origin": EVIL_ORIGIN}
        result = client.request(method, url, headers=request_headers,
                                timeout=timeout, allow_redirects=True,
                                safety_ignore_statuses={405, 501} if method == "OPTIONS" else set())
        if result.response is None:
            findings.append(make_finding(
                check="cors",
                severity="info",
                title=f"CORS {method} probe failed",
                evidence=result.error or "No HTTP response received.",
                recommendation="Review CORS manually if the endpoint is intended for browser API use.",
                category=CATEGORY_INFORMATIONAL,
                confidence=CONFIDENCE_LOW,
                confidence_score=0.3,
                exploitability=EXPLOITABILITY_NONE,
            ))
        else:
            responses.append(result.response)

    seen_states: set[tuple[str, str, bool]] = set()
    for response in responses:
        acao = response.headers.get("Access-Control-Allow-Origin")
        acac = response.headers.get("Access-Control-Allow-Credentials", "").lower()
        vary = response.headers.get("Vary", "")
        if not acao:
            continue
        state = (acao, acac, "origin" in vary.lower())
        if state in seen_states:
            continue
        seen_states.add(state)
        evidence = (
            f"{response.url} returned "
            f"Access-Control-Allow-Origin={acao!r}, "
            f"Access-Control-Allow-Credentials={acac!r}"
        )
        if acao == EVIL_ORIGIN and acac == "true":
            findings.append(make_finding(
                check="cors",
                severity="high",
                title="CORS reflects arbitrary origin with credentials",
                evidence=evidence,
                recommendation="Allow only trusted origins and avoid credentials on wildcard/reflected origins.",
                category="exploitable vulnerability",
                confidence=CONFIDENCE_HIGH,
                confidence_score=0.9,
                exploitability=EXPLOITABILITY_PRACTICAL,
                cwe=HEADER_MAPPINGS["cors"]["cwe"],
                owasp=HEADER_MAPPINGS["cors"]["owasp"],
                bugcrowd_vrt=HEADER_MAPPINGS["cors"]["vrt"],
            ))
        elif acao == EVIL_ORIGIN:
            findings.append(make_finding(
                check="cors",
                severity="medium",
                title="CORS reflects arbitrary origin",
                evidence=evidence,
                recommendation="Use an explicit allowlist instead of reflecting the request Origin.",
                category=CATEGORY_CHAINING,
                confidence=CONFIDENCE_HIGH,
                confidence_score=0.85,
                exploitability=EXPLOITABILITY_CONDITIONAL,
                cwe=HEADER_MAPPINGS["cors"]["cwe"],
                owasp=HEADER_MAPPINGS["cors"]["owasp"],
                bugcrowd_vrt=HEADER_MAPPINGS["cors"]["vrt"],
                false_positive_notes="Impact depends on exposed sensitive endpoints and credential model.",
            ))
        elif acao == "*" and acac == "true":
            findings.append(make_finding(
                check="cors",
                severity="low",
                title="CORS wildcard is combined with credentials",
                evidence=evidence,
                recommendation="Do not combine wildcard origins with credentialed CORS responses.",
                category=CATEGORY_HARDENING,
                confidence=CONFIDENCE_MEDIUM,
                confidence_score=0.55,
                exploitability=EXPLOITABILITY_THEORETICAL,
                cwe=HEADER_MAPPINGS["cors"]["cwe"],
                owasp=HEADER_MAPPINGS["cors"]["owasp"],
                bugcrowd_vrt=HEADER_MAPPINGS["cors"]["vrt"],
                false_positive_notes="Browsers reject credentialed wildcard CORS; treat as hardening unless a real client impact is demonstrated.",
            ))
        elif acao == "*":
            findings.append(make_finding(
                check="cors",
                severity="info",
                title="CORS wildcard origin observed",
                evidence=evidence,
                recommendation="Confirm this endpoint is intentionally public to browser clients.",
                category=CATEGORY_INFORMATIONAL,
                confidence=CONFIDENCE_HIGH,
                confidence_score=0.9,
                exploitability=EXPLOITABILITY_NONE,
                cwe=HEADER_MAPPINGS["cors"]["cwe"],
                owasp=HEADER_MAPPINGS["cors"]["owasp"],
                bugcrowd_vrt=HEADER_MAPPINGS["cors"]["vrt"],
            ))

        if acao == EVIL_ORIGIN and "origin" not in vary.lower():
            findings.append(make_finding(
                check="cors",
                severity="low",
                title="Reflected CORS response missing Vary: Origin",
                evidence=f"Vary header: {vary!r}",
                recommendation="Add Vary: Origin when CORS responses differ by Origin.",
                category=CATEGORY_HARDENING,
                confidence=CONFIDENCE_MEDIUM,
                confidence_score=0.65,
                exploitability=EXPLOITABILITY_THEORETICAL,
                cwe=HEADER_MAPPINGS["cors"]["cwe"],
                owasp=HEADER_MAPPINGS["cors"]["owasp"],
                bugcrowd_vrt=HEADER_MAPPINGS["cors"]["vrt"],
            ))

    return findings


def check_tls(url: str, *, timeout: float) -> list[Finding]:
    parsed = urlparse(url)
    if parsed.scheme != "https":
        if _is_loopback_host(parsed.hostname):
            return []
        return [make_finding(
            check="tls",
            severity="info",
            title="TLS check skipped for non-HTTPS target",
            evidence=f"Final URL: {url}",
            recommendation="Run the target over HTTPS to enable certificate checks.",
            category=CATEGORY_INFORMATIONAL,
            confidence=CONFIDENCE_HIGH,
            confidence_score=0.95,
            exploitability=EXPLOITABILITY_NONE,
        )]

    host = parsed.hostname
    if not host:
        return [make_finding(
            check="tls",
            severity="high",
            title="Could not parse HTTPS hostname",
            evidence=f"URL: {url}",
            recommendation="Use a valid URL with a hostname.",
            category=CATEGORY_INFORMATIONAL,
            confidence=CONFIDENCE_HIGH,
            confidence_score=0.95,
            exploitability=EXPLOITABILITY_NONE,
        )]
    port = parsed.port or 443

    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls_sock:
                cert = tls_sock.getpeercert()
                tls_version = tls_sock.version() or "unknown"
    except Exception as exc:
        return [make_finding(
            check="tls",
            severity="high",
            title="TLS handshake or certificate validation failed",
            evidence=f"{exc.__class__.__name__}: {exc}",
            recommendation="Fix certificate trust, hostname, expiry, and supported TLS versions.",
            category=CATEGORY_HARDENING,
            confidence=CONFIDENCE_HIGH,
            confidence_score=0.9,
            exploitability=EXPLOITABILITY_CONDITIONAL,
            cwe=HEADER_MAPPINGS["hsts"]["cwe"],
            owasp=HEADER_MAPPINGS["hsts"]["owasp"],
            bugcrowd_vrt=HEADER_MAPPINGS["hsts"]["vrt"],
        )]

    findings: list[Finding] = []
    not_after = cert.get("notAfter")
    if not_after:
        expires_at = datetime.fromtimestamp(
            ssl.cert_time_to_seconds(not_after), timezone.utc)
        days_left = (expires_at - datetime.now(timezone.utc)).days
        if days_left < 0:
            findings.append(make_finding(
                check="tls",
                severity="high",
                title="TLS certificate is expired",
                evidence=f"Certificate expired on {expires_at.isoformat()}",
                recommendation="Renew and deploy a valid certificate.",
                category=CATEGORY_HARDENING,
                confidence=CONFIDENCE_HIGH,
                confidence_score=0.95,
                exploitability=EXPLOITABILITY_CONDITIONAL,
                cwe=HEADER_MAPPINGS["hsts"]["cwe"],
                owasp=HEADER_MAPPINGS["hsts"]["owasp"],
                bugcrowd_vrt=HEADER_MAPPINGS["hsts"]["vrt"],
            ))
        elif days_left <= 14:
            findings.append(make_finding(
                check="tls",
                severity="medium",
                title="TLS certificate expires soon",
                evidence=f"Certificate expires in {days_left} day(s): {expires_at.isoformat()}",
                recommendation="Renew the certificate before expiry.",
                category=CATEGORY_HARDENING,
                confidence=CONFIDENCE_HIGH,
                confidence_score=0.9,
                exploitability=EXPLOITABILITY_THEORETICAL,
                cwe=HEADER_MAPPINGS["hsts"]["cwe"],
                owasp=HEADER_MAPPINGS["hsts"]["owasp"],
                bugcrowd_vrt=HEADER_MAPPINGS["hsts"]["vrt"],
            ))

    if tls_version in {"SSLv3", "TLSv1", "TLSv1.1"}:
        findings.append(make_finding(
            check="tls",
            severity="high",
            title="Obsolete TLS protocol negotiated",
            evidence=f"Negotiated version: {tls_version}",
            recommendation="Disable legacy SSL/TLS versions; require TLS 1.2 or newer.",
            category=CATEGORY_HARDENING,
            confidence=CONFIDENCE_HIGH,
            confidence_score=0.95,
            exploitability=EXPLOITABILITY_CONDITIONAL,
            cwe=HEADER_MAPPINGS["hsts"]["cwe"],
            owasp=HEADER_MAPPINGS["hsts"]["owasp"],
            bugcrowd_vrt=HEADER_MAPPINGS["hsts"]["vrt"],
        ))

    return findings


class PassiveHtmlParser(HTMLParser):
    def __init__(self, base_url: str):
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self.comments: list[str] = []
        self.resource_urls: list[tuple[str, str]] = []
        self.form_actions: list[str] = []
        self.password_inputs = 0

    def handle_comment(self, data: str) -> None:
        stripped = data.strip()
        if stripped:
            self.comments.append(stripped)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, Optional[str]]]) -> None:
        attr = {name.lower(): value for name, value in attrs if value is not None}
        if tag == "script" and attr.get("src"):
            self.resource_urls.append(("script", urljoin(self.base_url, attr["src"])))
        elif tag == "link" and attr.get("href"):
            rel = (attr.get("rel") or "").lower()
            if "stylesheet" in rel or attr.get("as") in {"script", "style"}:
                self.resource_urls.append(("link", urljoin(self.base_url, attr["href"])))
        elif tag in {"img", "iframe", "audio", "video", "source"} and attr.get("src"):
            self.resource_urls.append((tag, urljoin(self.base_url, attr["src"])))
        elif tag == "form":
            self.form_actions.append(urljoin(self.base_url, attr.get("action") or self.base_url))
        elif tag == "input" and (attr.get("type") or "").lower() == "password":
            self.password_inputs += 1


def check_content(response: requests.Response) -> list[Finding]:
    ctype = response.headers.get("content-type", "").lower()
    if "html" not in ctype and not response.text.lstrip().startswith("<"):
        return []

    parser = PassiveHtmlParser(response.url)
    parser.feed(response.text[:200_000])
    findings: list[Finding] = []
    parsed = urlparse(response.url)
    is_https = parsed.scheme == "https"
    is_loopback = _is_loopback_host(parsed.hostname)

    sensitive_comments = [
        redact(comment, 220) for comment in parser.comments
        if SECRET_COMMENT_RE.search(comment)
    ][:3]
    if sensitive_comments:
        findings.append(make_finding(
            check="content",
            severity="medium",
            title="Sensitive-looking data appears in HTML comments",
            evidence=" | ".join(sensitive_comments),
            recommendation="Remove secrets, credentials, and internal notes from rendered HTML.",
            category=CATEGORY_HARDENING,
            confidence=CONFIDENCE_MEDIUM,
            confidence_score=0.7,
            exploitability=EXPLOITABILITY_CONDITIONAL,
            false_positive_notes="Keyword matches in comments require manual confirmation before reporting.",
        ))

    if parser.password_inputs and not is_https and not is_loopback:
        findings.append(make_finding(
            check="content",
            severity="high",
            title="Password input is served over HTTP",
            evidence=f"{parser.password_inputs} password input(s) observed on {response.url}",
            recommendation="Serve login and credential collection pages only over HTTPS.",
            category=CATEGORY_EXPLOITABLE,
            confidence=CONFIDENCE_HIGH,
            confidence_score=0.9,
            exploitability=EXPLOITABILITY_PRACTICAL,
            cwe=["CWE-319"],
            owasp=["OWASP Top 10 A02:2021"],
            bugcrowd_vrt="Sensitive Data Exposure",
        ))

    insecure_form_actions = [
        action for action in parser.form_actions
        if urlparse(action).scheme == "http" and not _is_loopback_host(urlparse(action).hostname)
    ][:5]
    if is_https and insecure_form_actions:
        findings.append(make_finding(
            check="content",
            severity="medium",
            title="HTTPS page submits a form over HTTP",
            evidence=", ".join(insecure_form_actions),
            recommendation="Use HTTPS form actions for all credential or user-data submissions.",
            category=CATEGORY_HARDENING,
            confidence=CONFIDENCE_HIGH,
            confidence_score=0.85,
            exploitability=EXPLOITABILITY_CONDITIONAL,
            cwe=["CWE-319"],
            owasp=["OWASP Top 10 A02:2021"],
            bugcrowd_vrt="Sensitive Data Exposure",
        ))

    mixed_active = []
    mixed_passive = []
    if is_https:
        for tag, resource_url in parser.resource_urls:
            resource = urlparse(resource_url)
            if resource.scheme != "http" or _is_loopback_host(resource.hostname):
                continue
            if tag in {"script", "link", "iframe"}:
                mixed_active.append(resource_url)
            else:
                mixed_passive.append(resource_url)
    if mixed_active:
        findings.append(make_finding(
            check="content",
            severity="medium",
            title="HTTPS page references active HTTP resources",
            evidence=", ".join(mixed_active[:5]),
            recommendation="Load scripts, stylesheets, frames, and other active content over HTTPS only.",
            category=CATEGORY_HARDENING,
            confidence=CONFIDENCE_HIGH,
            confidence_score=0.85,
            exploitability=EXPLOITABILITY_CONDITIONAL,
            cwe=["CWE-319", "CWE-829"],
            owasp=["OWASP Top 10 A02:2021", "OWASP Top 10 A08:2021"],
            bugcrowd_vrt="Mixed Content",
        ))
    if mixed_passive:
        findings.append(make_finding(
            check="content",
            severity="low",
            title="HTTPS page references passive HTTP resources",
            evidence=", ".join(mixed_passive[:5]),
            recommendation="Load images and media over HTTPS to avoid mixed-content warnings and leakage.",
            category=CATEGORY_HARDENING,
            confidence=CONFIDENCE_HIGH,
            confidence_score=0.8,
            exploitability=EXPLOITABILITY_THEORETICAL,
            cwe=["CWE-319"],
            owasp=["OWASP Top 10 A02:2021"],
            bugcrowd_vrt="Mixed Content",
        ))
    return findings


def check_cache_headers(response: requests.Response) -> list[Finding]:
    headers = response.headers
    findings: list[Finding] = []
    ctype = headers.get("content-type", "").lower()
    cache_control = headers.get("Cache-Control", "")
    pragma = headers.get("Pragma", "")
    expires = headers.get("Expires", "")
    sensitive_context = bool(_set_cookie_headers(response))
    sensitive_type = "application/json" in ctype or (
        sensitive_context and "text/html" in ctype)

    if sensitive_type and not cache_control and not pragma and not expires:
        findings.append(make_finding(
            check="cache",
            severity="low",
            title="Missing cache-control headers on dynamic-looking response",
            evidence=f"Content-Type={ctype!r}; no Cache-Control/Pragma/Expires observed.",
            recommendation="Set explicit Cache-Control for pages or API responses that may contain user data.",
            category=CATEGORY_HARDENING,
            confidence=CONFIDENCE_MEDIUM,
            confidence_score=0.6,
            exploitability=EXPLOITABILITY_CONDITIONAL,
            cwe=HEADER_MAPPINGS["cache"]["cwe"],
            owasp=HEADER_MAPPINGS["cache"]["owasp"],
            bugcrowd_vrt=HEADER_MAPPINGS["cache"]["vrt"],
            false_positive_notes="Public static pages can be safely cacheable; confirm data sensitivity manually.",
        ))

    if sensitive_context and "public" in cache_control.lower():
        findings.append(make_finding(
            check="cache",
            severity="medium",
            title="Cookie-setting response is publicly cacheable",
            evidence=f"Cache-Control={cache_control!r}; Set-Cookie observed.",
            recommendation="Avoid public caching on responses that set session or user-specific cookies.",
            category=CATEGORY_CHAINING,
            confidence=CONFIDENCE_MEDIUM,
            confidence_score=0.7,
            exploitability=EXPLOITABILITY_CONDITIONAL,
            cwe=HEADER_MAPPINGS["cache"]["cwe"],
            owasp=HEADER_MAPPINGS["cache"]["owasp"],
            bugcrowd_vrt=HEADER_MAPPINGS["cache"]["vrt"],
        ))
    return findings


def check_methods(client: SafeHttpClient, url: str, *, timeout: float) -> list[Finding]:
    result = client.request("OPTIONS", url, timeout=timeout, allow_redirects=True,
                            safety_ignore_statuses={405, 501})
    if result.response is None:
        return [make_finding(
            check="methods",
            severity="info",
            title="OPTIONS method probe failed",
            evidence=result.error or "No HTTP response received.",
            recommendation="Review allowed HTTP methods manually if this is an API endpoint.",
            category=CATEGORY_INFORMATIONAL,
            confidence=CONFIDENCE_LOW,
            confidence_score=0.3,
            exploitability=EXPLOITABILITY_NONE,
        )]
    response = result.response

    allow = response.headers.get("Allow", "")
    dav = response.headers.get("DAV", "")
    methods = {m.strip().upper() for m in allow.split(",") if m.strip()}
    risky = sorted(methods & {"TRACE", "TRACK", "PUT", "DELETE", "PATCH"})
    findings: list[Finding] = []
    if "TRACE" in risky or "TRACK" in risky:
        findings.append(make_finding(
            check="methods",
            severity="medium",
            title="TRACE/TRACK appears enabled",
            evidence=f"Allow={allow!r}",
            recommendation="Disable TRACE/TRACK unless there is a documented operational requirement.",
            category=CATEGORY_HARDENING,
            confidence=CONFIDENCE_MEDIUM,
            confidence_score=0.7,
            exploitability=EXPLOITABILITY_CONDITIONAL,
            cwe=HEADER_MAPPINGS["methods"]["cwe"],
            owasp=HEADER_MAPPINGS["methods"]["owasp"],
            bugcrowd_vrt=HEADER_MAPPINGS["methods"]["vrt"],
        ))
    other_risky = [m for m in risky if m not in {"TRACE", "TRACK"}]
    if other_risky:
        findings.append(make_finding(
            check="methods",
            severity="info",
            title="State-changing HTTP methods advertised",
            evidence=f"Allow={allow!r}; DAV={dav!r}",
            recommendation="Confirm authentication and authorization are enforced for state-changing methods.",
            category=CATEGORY_INFORMATIONAL,
            confidence=CONFIDENCE_MEDIUM,
            confidence_score=0.65,
            exploitability=EXPLOITABILITY_NONE,
            cwe=HEADER_MAPPINGS["methods"]["cwe"],
            owasp=HEADER_MAPPINGS["methods"]["owasp"],
            bugcrowd_vrt=HEADER_MAPPINGS["methods"]["vrt"],
            false_positive_notes="Advertising PUT/DELETE/PATCH is not a bug when properly authorized.",
        ))
    return findings


def check_debug_headers(response: requests.Response) -> list[Finding]:
    debug_names = (
        "X-Debug",
        "X-Debug-Token",
        "X-Debug-Token-Link",
        "X-Env",
        "X-Environment",
        "X-Runtime",
        "X-Request-Id",
        "X-Correlation-Id",
        "X-AspNet-Version",
        "X-AspNetMvc-Version",
        "X-Generator",
    )
    observed = []
    for name in debug_names:
        value = response.headers.get(name)
        if value:
            observed.append(f"{name}: {value}")
    if not observed:
        return []
    severity = "low" if any("debug" in item.lower() or "environment" in item.lower()
                            for item in observed) else "info"
    return [make_finding(
        check="debug",
        severity=severity,
        title="Debug or diagnostic headers exposed",
        evidence="; ".join(observed[:6]),
        recommendation="Expose only correlation IDs needed for support; remove debug/environment details.",
        category=CATEGORY_HARDENING if severity == "low" else CATEGORY_INFORMATIONAL,
        confidence=CONFIDENCE_HIGH,
        confidence_score=0.9,
        exploitability=EXPLOITABILITY_THEORETICAL if severity == "low" else EXPLOITABILITY_NONE,
        cwe=HEADER_MAPPINGS["debug"]["cwe"],
        owasp=HEADER_MAPPINGS["debug"]["owasp"],
        bugcrowd_vrt=HEADER_MAPPINGS["debug"]["vrt"],
    )]


def check_redirects(response: requests.Response) -> list[Finding]:
    findings: list[Finding] = []
    history = response.history or []
    if len(history) >= 5:
        findings.append(make_finding(
            check="redirects",
            severity="info",
            title="Long redirect chain observed",
            evidence=" -> ".join([r.url for r in history] + [response.url]),
            recommendation="Keep redirect chains short to reduce security review ambiguity and latency.",
            category=CATEGORY_INFORMATIONAL,
            confidence=CONFIDENCE_HIGH,
            confidence_score=0.9,
            exploitability=EXPLOITABILITY_NONE,
        ))
    urls = [r.url for r in history] + [response.url]
    schemes = [urlparse(u).scheme for u in urls]
    if "https" in schemes and schemes[-1] == "http":
        findings.append(make_finding(
            check="redirects",
            severity="medium",
            title="Redirect chain downgrades from HTTPS to HTTP",
            evidence=" -> ".join(urls),
            recommendation="Avoid redirecting secure requests to plaintext HTTP.",
            category=CATEGORY_HARDENING,
            confidence=CONFIDENCE_HIGH,
            confidence_score=0.9,
            exploitability=EXPLOITABILITY_CONDITIONAL,
            cwe=HEADER_MAPPINGS["hsts"]["cwe"],
            owasp=HEADER_MAPPINGS["hsts"]["owasp"],
            bugcrowd_vrt=HEADER_MAPPINGS["hsts"]["vrt"],
        ))
    return findings


def write_scan_reports(result: ScanResult, *, json_path: str,
                       md_path: str, html_path: Optional[str] = None) -> tuple[str, str, Optional[str]]:
    with open(json_path, "w") as f:
        json.dump(result.to_dict(), f, indent=2)
        f.write("\n")
    _chmod_private(json_path)

    with open(md_path, "w") as f:
        f.write(render_markdown(result))
    _chmod_private(md_path)
    if html_path:
        with open(html_path, "w") as f:
            f.write(render_html(result))
        _chmod_private(html_path)
    return json_path, md_path, html_path


def render_markdown(result: ScanResult) -> str:
    lines = [
        "# apisec — Web Scan Report",
        "",
        f"- **Target**: `{result.target}`",
        f"- **Final URL**: `{result.final_url}`",
        f"- **HTTP status**: `{result.status_code}`",
        f"- **Checked at**: `{result.checked_at}`",
        f"- **Profile**: `{result.profile}`",
        f"- **Checks run**: `{', '.join(result.checks_run)}`",
        "",
        "## Summary",
        "",
    ]

    counts: dict[str, int] = {}
    for finding in result.findings:
        counts[finding.severity] = counts.get(finding.severity, 0) + 1
    if counts:
        lines.extend(["| Severity | Count |", "|---|---|"])
        for severity in ("high", "medium", "low", "info"):
            if severity in counts:
                lines.append(f"| **{severity.upper()}** | {counts[severity]} |")
    else:
        lines.append("No findings from selected checks.")

    if result.notes:
        lines.extend(["", "## Notes", ""])
        for note in result.notes:
            lines.append(f"- {note}")

    if result.redirects:
        lines.extend(["", "## Redirects", ""])
        for url in result.redirects:
            lines.append(f"- `{url}`")

    if result.safety_observations:
        lines.extend(["", "## Operational Context", ""])
        for observation in result.safety_observations:
            lines.append(f"- {observation}")

    if result.findings:
        lines.extend(["", "## Findings", ""])
        for finding in result.findings:
            lines.extend([
                f"### {finding.severity.upper()} — {finding.title}",
                "",
                f"- **Check**: {finding.check}",
                f"- **Category**: {finding.category}",
                f"- **Confidence**: {finding.confidence} ({finding.confidence_score:.2f})",
                f"- **Exploitability**: {finding.exploitability}",
                f"- **CWE**: {', '.join(finding.cwe) or 'n/a'}",
                f"- **OWASP**: {', '.join(finding.owasp) or 'n/a'}",
                f"- **Bugcrowd VRT**: {finding.bugcrowd_vrt or 'n/a'}",
                f"- **Evidence**: {finding.evidence}",
                f"- **Recommendation**: {finding.recommendation}",
                f"- **Reproducibility notes**: {finding.reproducibility}",
                "",
            ])
            if finding.false_positive_notes:
                lines.extend([
                    f"- **False-positive notes**: {finding.false_positive_notes}",
                    "",
                ])
    return "\n".join(lines).rstrip() + "\n"


def render_html(result: ScanResult) -> str:
    severity_rows = []
    counts: dict[str, int] = {}
    for finding in result.findings:
        counts[finding.severity] = counts.get(finding.severity, 0) + 1
    for severity in ("critical", "high", "medium", "low", "info"):
        if severity in counts:
            severity_rows.append(
                f"<tr><td>{html.escape(severity_label(severity))}</td>"
                f"<td>{counts[severity]}</td>"
                f"<td>{html.escape(severity_explanation(severity))}</td></tr>")
    findings_html = []
    for finding in result.findings:
        findings_html.append(f"""
        <section class="finding {html.escape(finding.severity)}">
          <h3>{html.escape(severity_label(finding.severity))} - {html.escape(finding.title)}</h3>
          <dl>
            <dt>Check / Teste</dt><dd>{html.escape(finding.check)}</dd>
            <dt>Severity / Severidade</dt><dd>{html.escape(severity_explanation(finding.severity))}</dd>
            <dt>Category / Categoria</dt><dd>{html.escape(finding.category)}<br><small>{html.escape(category_explanation(finding.category))}</small></dd>
            <dt>Confidence / Confianca</dt><dd>{html.escape(finding.confidence)} ({finding.confidence_score:.2f})<br><small>{html.escape(confidence_explanation(finding.confidence))}</small></dd>
            <dt>Exploitability / Explorabilidade</dt><dd>{html.escape(finding.exploitability)}</dd>
            <dt>CWE</dt><dd>{html.escape(", ".join(finding.cwe) or "n/a")}</dd>
            <dt>OWASP</dt><dd>{html.escape(", ".join(finding.owasp) or "n/a")}</dd>
            <dt>Bugcrowd VRT</dt><dd>{html.escape(finding.bugcrowd_vrt or "n/a")}</dd>
            <dt>Evidence / Evidencia</dt><dd><code>{html.escape(finding.evidence)}</code></dd>
            <dt>Remediation / Correcao</dt><dd>{html.escape(finding.recommendation)}</dd>
            <dt>Reproducibility / Reproducao</dt><dd>{html.escape(finding.reproducibility)}</dd>
          </dl>
        </section>
        """)
    notes = "".join(f"<li>{html.escape(n)}</li>" for n in result.notes)
    observations = "".join(
        f"<li>{html.escape(o)}</li>" for o in result.safety_observations)
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>apisec Web Scan Report</title>
  <style>
    body {{ font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, sans-serif; margin: 32px; color: #172026; }}
    header, section {{ max-width: 960px; }}
    table {{ border-collapse: collapse; margin: 16px 0; }}
    th, td {{ border: 1px solid #d7dde2; padding: 8px 10px; text-align: left; }}
    .finding {{ border-left: 4px solid #8a98a8; padding: 12px 16px; margin: 18px 0; background: #f8fafc; }}
    .high {{ border-left-color: #b42318; }}
    .medium {{ border-left-color: #b54708; }}
    .low {{ border-left-color: #175cd3; }}
    .info {{ border-left-color: #475467; }}
    dt {{ font-weight: 700; margin-top: 8px; }}
    dd {{ margin-left: 0; }}
    small {{ color: #5d6674; }}
    code {{ white-space: pre-wrap; word-break: break-word; }}
  </style>
</head>
<body>
  <header>
    <h1>apisec Web Scan Report / Relatorio Web</h1>
    <p><strong>Target:</strong> <code>{html.escape(result.target)}</code></p>
    <p><strong>Final URL:</strong> <code>{html.escape(str(result.final_url))}</code></p>
    <p><strong>Status:</strong> {html.escape(str(result.status_code))}</p>
    <p><strong>Profile:</strong> {html.escape(result.profile)}</p>
    <p><strong>Checks:</strong> {html.escape(", ".join(result.checks_run))}</p>
  </header>
  <section>
    <h2>Summary / Resumo</h2>
    <table><tbody>{''.join(severity_rows) or '<tr><td>No findings</td><td>0</td></tr>'}</tbody></table>
  </section>
  <section>
    <h2>How to read severity / Como ler a severidade</h2>
    <table><tbody>{severity_guide_rows()}</tbody></table>
  </section>
  <section>
    <h2>Notes / Notas</h2>
    <ul>{notes or '<li>No notes.</li>'}</ul>
  </section>
  <section>
    <h2>Operational Context / Contexto operacional</h2>
    <ul>{observations or '<li>No WAF/CDN/captcha/limit context observed.</li>'}</ul>
  </section>
  <section>
    <h2>Findings / Achados</h2>
    {''.join(findings_html) or '<p>No findings from selected checks.</p>'}
  </section>
</body>
</html>
"""


def _set_cookie_headers(response: requests.Response) -> list[str]:
    raw_headers = getattr(response.raw, "headers", None)
    if raw_headers is not None:
        if hasattr(raw_headers, "getlist"):
            return list(raw_headers.getlist("Set-Cookie"))
        if hasattr(raw_headers, "get_all"):
            return list(raw_headers.get_all("Set-Cookie"))
    value = response.headers.get("Set-Cookie")
    return [value] if value else []


def _looks_sensitive_cookie(name: str) -> bool:
    lowered = name.lower()
    markers = ("session", "sess", "auth", "token", "jwt", "sid", "csrf")
    return any(marker in lowered for marker in markers)


def _is_loopback_host(host: Optional[str]) -> bool:
    if not host:
        return False
    if host.lower() in {"localhost", "localhost.localdomain"}:
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _safety_stop_finding(exc: Exception) -> Finding:
    return make_finding(
        check="operational-safety",
        severity="info",
        title="Scan stopped by safety rule",
        evidence=str(exc),
        recommendation="Pause testing and review target behavior before continuing.",
        category=CATEGORY_INFORMATIONAL,
        confidence=CONFIDENCE_HIGH,
        confidence_score=0.95,
        exploitability=EXPLOITABILITY_NONE,
    )


def _dedupe_findings(findings: list[Finding]) -> list[Finding]:
    seen: set[tuple[str, str, str]] = set()
    out: list[Finding] = []
    for finding in findings:
        key = (finding.check, finding.title, finding.evidence)
        if key in seen:
            continue
        seen.add(key)
        out.append(finding)
    return out


def _chmod_private(path: str) -> None:
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def _result(target: str, final_url: Optional[str], status_code: Optional[int],
            checks_run: list[str], findings: list[Finding],
            notes: list[str], profile_name: str,
            redirects: Optional[list[str]] = None,
            safety_observations: Optional[list[str]] = None) -> ScanResult:
    return ScanResult(
        target=target,
        final_url=final_url,
        status_code=status_code,
        checked_at=datetime.now(timezone.utc).isoformat(),
        profile=profile_name,
        checks_run=checks_run,
        findings=sort_findings(_dedupe_findings(findings)),
        notes=notes,
        redirects=redirects or [],
        safety_observations=safety_observations or [],
    )

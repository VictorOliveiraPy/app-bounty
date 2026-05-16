"""Test runner.

Resolves an IDs JSON + token files + a TestSpec into an HTTP request, prints
the equivalent curl, optionally executes it under rate-limit constraints,
and logs a structured event.
"""
import json
import os
import re
import shlex
import sys
from typing import Any, Optional

import requests

from apisec.assertions import (
    max_collection_size,
    no_reflected_mass_assignment,
    run_assertions,
    sensitive_fields_absent,
    status_in,
)
from apisec.config import Config
from apisec.eventlog import log_event
from apisec.findings import (
    CATEGORY_EXPLOITABLE,
    CONFIDENCE_HIGH,
    EXPLOITABILITY_PRACTICAL,
    Finding,
    make_finding,
)
from apisec.http_client import HttpClientConfig, SafeHttpClient
from apisec.plugins.base import TestSpec
from apisec.redaction import redact, redact_obj
from apisec.safety import RateLimitPolicy, SafetyStop
from apisec.scope import ScopePolicy
from apisec.taxonomy import API_MAPPINGS


# ─── Placeholder data for dry-run when IDs/tokens are absent ────────────────
PLACEHOLDER_IDS = {
    "A": {"label": "A", "user_id": 11111111},
    "B": {"label": "B", "user_id": 22222222, "shop_id": 99999999,
          "shop_name": "(placeholder)", "listing_ids_active": [301301301],
          "listing_ids_draft": [302302302], "receipt_ids": [401401401]},
}
PLACEHOLDER_TOKEN = {
    "access_token":  "PLACEHOLDER_TOKEN_NOT_REAL.dry-run",
    "refresh_token": "PLACEHOLDER_REFRESH_NOT_REAL",
    "expires_at":    0,
}


# ─── State loading ──────────────────────────────────────────────────────────
def load_ids(path: str, dry_run: bool) -> dict:
    if os.path.exists(path):
        with open(path) as f:
            return json.load(f)
    if dry_run:
        print(f"[dry-run] {path} missing — using placeholders.", file=sys.stderr)
        return PLACEHOLDER_IDS
    raise SystemExit(f"[-] {path} not found. Run `apisec ids discover` first, "
                     f"or pass dry-run mode.")


def load_tokens(path: str, dry_run: bool) -> dict:
    if os.path.exists(path):
        with open(path) as f:
            return json.load(f)
    if dry_run:
        print(f"[dry-run] {path} missing — using placeholder token.", file=sys.stderr)
        return PLACEHOLDER_TOKEN
    raise SystemExit(f"[-] {path} not found. Run `apisec auth login --account ...` "
                     f"first, or pass dry-run mode.")


# ─── Path template resolution ───────────────────────────────────────────────
_PLACEHOLDER_RE = re.compile(r"\{([^}]+)\}")
_INDEX_RE       = re.compile(r"^(\w+)\[(\d+)\]$")


def resolve_path(template: str, ids: dict) -> str:
    """
    Replace `{A.shop_id}` or `{B.listing_ids_active[0]}` with real values.

    Account labels are the top-level keys in `ids` ('A', 'B', ...).
    Indexes like `[0]` work on list fields.
    """
    def sub(match: re.Match) -> str:
        spec = match.group(1)
        try:
            account, key = spec.split(".", 1)
        except ValueError:
            raise ValueError(f"Bad placeholder syntax: '{{{spec}}}' — use 'A.field'")
        acct = ids.get(account)
        if not acct:
            raise ValueError(f"No data for account '{account}'")

        m = _INDEX_RE.match(key)
        if m:
            field, idx = m.group(1), int(m.group(2))
            arr = acct.get(field) or []
            if idx >= len(arr):
                raise ValueError(f"Index out of range: {spec}")
            return str(arr[idx])

        val = acct.get(key)
        if val is None:
            raise ValueError(f"Missing field: {spec}")
        return str(val)

    return _PLACEHOLDER_RE.sub(sub, template)


def resolve_payload(value: Any, ids: dict) -> Any:
    if isinstance(value, str):
        has_api_placeholder = any("." in m.group(1) for m in _PLACEHOLDER_RE.finditer(value))
        return resolve_path(value, ids) if has_api_placeholder else value
    if isinstance(value, list):
        return [resolve_payload(item, ids) for item in value]
    if isinstance(value, dict):
        return {key: resolve_payload(item, ids) for key, item in value.items()}
    return value


# ─── Pretty-printing for dry-run / verbose output ───────────────────────────
def format_curl(method: str, url: str, headers: dict,
                body: Optional[dict] = None) -> str:
    safe = dict(headers)
    if "Authorization" in safe:
        bearer = safe["Authorization"].replace("Bearer ", "")
        safe["Authorization"] = f"Bearer {bearer[:12]}...[REDACTED]"
    for k in list(safe.keys()):
        if k.lower() == "x-api-key":
            safe[k] = f"{safe[k][:6]}...[REDACTED]"
    parts = [r"curl -s -w '\nHTTP_STATUS:%{http_code}'", f"  -X {method}"]
    for k, v in safe.items():
        parts.append(f"  -H {shlex.quote(f'{k}: {v}')}")
    if body is not None:
        parts.append("  -H 'Content-Type: application/json'")
        parts.append(f"  -d {shlex.quote(json.dumps(body, separators=(',', ':')))}")
    parts.append(f"  {shlex.quote(url)}")
    return " \\\n".join(parts)


def request_body_for(spec: TestSpec) -> Optional[dict]:
    if spec.protocol == "graphql":
        return {
            "query": spec.graphql_query or "",
            "variables": spec.graphql_variables or {},
        }
    return spec.body


def method_for(spec: TestSpec) -> str:
    if spec.protocol == "graphql":
        return "POST"
    return spec.method


def severity_level(spec: TestSpec) -> str:
    guess = spec.severity_guess.upper().split("-")[0]
    return {
        "P1": "high",
        "P2": "medium",
        "P3": "low",
        "P4": "info",
        "P5": "info",
    }.get(guess, "medium")


def default_assertions_for(spec: TestSpec):
    assertions = [status_in(spec.expected_statuses)]
    if spec.sensitive_fields:
        assertions.append(sensitive_fields_absent(spec.sensitive_fields))
    if spec.max_collection_size is not None:
        assertions.append(max_collection_size(spec.max_collection_size))
    if spec.forbidden_request_fields:
        assertions.append(no_reflected_mass_assignment(spec.forbidden_request_fields))
    return assertions


def is_state_changing(spec: TestSpec) -> bool:
    return spec.method.upper() not in {"GET", "HEAD", "OPTIONS", "TRACE"}


def finding_from_custom_note(spec: TestSpec, note: str) -> Finding:
    mapping = API_MAPPINGS["property_level"]
    return make_finding(
        check="custom-assessor",
        severity=severity_level(spec),
        title=f"{spec.test_id} custom assessor flagged response",
        evidence=note,
        recommendation=spec.remediation,
        category=CATEGORY_EXPLOITABLE,
        confidence=CONFIDENCE_HIGH,
        confidence_score=0.85,
        exploitability=EXPLOITABILITY_PRACTICAL,
        cwe=spec.cwe or mapping["cwe"],
        owasp=spec.owasp or mapping["owasp"],
        bugcrowd_vrt=spec.bugcrowd_vrt or mapping["vrt"],
        reproducibility=spec.reproducibility,
    )


def banner(spec: TestSpec) -> None:
    bar = "─" * 76
    print(f"\n{bar}")
    print(f"  {spec.test_id} — {spec.name}")
    print(f"  OWASP: {spec.owasp_category}    Severity-guess: {spec.severity_guess}")
    if spec.destructive:
        print(f"  [DESTRUCTIVE]")
    print(f"  Hypothesis: {spec.hypothesis}")
    print(bar)


# ─── Verdict ────────────────────────────────────────────────────────────────
def assess(observed_status: int, expected: list[int],
           custom_assessor_result: Optional[str]) -> str:
    if custom_assessor_result:
        return "CANDIDATE_BUG"
    if observed_status in expected:
        return "NORMAL"
    if observed_status in (200, 201, 204) and observed_status not in expected:
        return "CANDIDATE_BUG"
    if observed_status == 429 or observed_status >= 500:
        return "INCONCLUSIVE_STOP"
    return "INCONCLUSIVE"


def assess_with_findings(observed_status: int, expected: list[int],
                         custom_assessor_result: Optional[str],
                         findings: list[Finding]) -> str:
    if findings:
        return "CANDIDATE_BUG"
    return assess(observed_status, expected, custom_assessor_result)


# ─── Main execution ─────────────────────────────────────────────────────────
def run_test(spec: TestSpec, cfg: Config, *, dry_run: bool,
             allow_destructive: bool = False,
             allow_state_change: bool = False,
             scope: Optional[ScopePolicy] = None) -> dict:
    """Executes one TestSpec against the provider declared in cfg."""

    provider = cfg.load_provider(dry_run=dry_run)
    ids      = load_ids(cfg.ids_file, dry_run)

    # Token belongs to the ACTOR account (the attacker), not the target.
    account  = cfg.account(spec.token_label)
    tokens   = load_tokens(account.token_file, dry_run)

    # Resolve {A.x} / {B.y} placeholders in the path against IDs.
    try:
        path = resolve_path(spec.path_template, ids)
    except ValueError as e:
        print(f"[!] Path resolution failed: {e}")
        if dry_run:
            print( "    (dry-run continues with literal template — fix your IDs "
                   "before going live.)")
            path = spec.path_template
        else:
            raise SystemExit(2)

    url     = f"{provider.api_base}{path}"
    headers = provider.build_headers(tokens["access_token"], cfg.handle)
    method = method_for(spec)
    try:
        body = resolve_payload(request_body_for(spec), ids)
    except ValueError as e:
        print(f"[!] Body resolution failed: {e}")
        if dry_run:
            body = request_body_for(spec)
        else:
            raise SystemExit(2)

    banner(spec)
    print(f"\nRequest equivalent:\n"
          f"{format_curl(method, url, headers, body)}\n")
    if spec.extra_warning:
        print(f"NOTE: {spec.extra_warning}\n")

    base_event = {
        "test_id":            spec.test_id,
        "name":               spec.name,
        "owasp":              spec.owasp_category,
        "severity_guess":     spec.severity_guess,
        "token_label":        spec.token_label,
        "target_account":     spec.target_account,
        "method":             method,
        "protocol":           spec.protocol,
        "url":                url,
        "expected_statuses":  spec.expected_statuses,
        "body":               redact_obj(body, cfg.body_max_length),
        "destructive":        spec.destructive,
        "state_changing":     is_state_changing(spec),
        "classification":     {
            "category": spec.finding_category,
            "confidence_hint": spec.confidence_hint,
            "exploitability": spec.exploitability,
            "cwe": spec.cwe,
            "owasp": spec.owasp,
            "bugcrowd_vrt": spec.bugcrowd_vrt,
        },
        "remediation":        spec.remediation,
        "reproducibility":    spec.reproducibility,
    }

    # ── dry-run early exit ──────────────────────────────────────────────────
    if dry_run:
        print("[dry-run] Not sent. Pass --live to execute against the real API.")
        ev = {**base_event, "mode": "dry-run", "verdict": "DRY_RUN"}
        log_event(ev, cfg.jsonl_log)
        return ev

    # ── destructive guard ───────────────────────────────────────────────────
    if spec.destructive and not allow_destructive:
        print("[!] Destructive test — pass --i-confirm-destructive to actually send.")
        print("    Forcing dry-run for safety.")
        ev = {**base_event, "mode": "dry-run-forced", "verdict": "DRY_RUN"}
        log_event(ev, cfg.jsonl_log)
        return ev
    if is_state_changing(spec) and not allow_state_change:
        print("[!] State-changing test — pass --i-confirm-state-change to actually send.")
        print("    Forcing dry-run for safety.")
        ev = {**base_event, "mode": "dry-run-forced", "verdict": "DRY_RUN"}
        log_event(ev, cfg.jsonl_log)
        return ev

    # ── live request ────────────────────────────────────────────────────────
    print(f"[live] Low-noise send: delay={cfg.rate_delay}s jitter<= {cfg.rate_jitter}s")
    client = SafeHttpClient(HttpClientConfig(
        timeout=20,
        scope=scope,
        budget_key="api_live",
        rate_limit=RateLimitPolicy(
            delay_seconds=cfg.rate_delay,
            jitter_seconds=cfg.rate_jitter,
            max_retries=0,
            stop_on_429=cfg.hard_stop_on_429,
            stop_on_5xx=cfg.hard_stop_on_5xx,
            stop_on_waf=cfg.hard_stop_on_waf,
            stop_on_captcha=cfg.hard_stop_on_captcha,
            max_consecutive_5xx=cfg.max_consecutive_5xx,
        ),
    ))
    try:
        result = client.request(method, url, headers=headers,
                                json=body if body is not None else None)
        if result.response is None:
            raise requests.RequestException(result.error or "no response")
        r = result.response
    except SafetyStop as e:
        print(f"[safety-stop] {e}")
        ev = {**base_event, "mode": "live", "verdict": "INCONCLUSIVE_STOP",
              "safety_stop": str(e)}
        log_event(ev, cfg.jsonl_log)
        return ev
    except requests.RequestException as e:
        print(f"[!] Network error: {e}")
        ev = {**base_event, "mode": "live", "verdict": "NETWORK_ERROR", "error": str(e)}
        log_event(ev, cfg.jsonl_log)
        return ev

    # Optional custom assessor (e.g., PII inspection on 200)
    custom_note: Optional[str] = None
    if spec.custom_assessor:
        try:
            parsed = r.json() if r.headers.get("content-type", "").startswith(
                "application/json") else None
            custom_note = spec.custom_assessor(r.status_code, parsed)
        except Exception as e:
            custom_note = f"(assessor error: {e})"

    findings: list[Finding] = []
    parsed_body = None
    try:
        parsed_body = r.json() if r.headers.get("content-type", "").startswith(
            "application/json") else None
    except Exception:
        parsed_body = None

    assertion_results = run_assertions(
        default_assertions_for(spec),
        status=r.status_code,
        body=parsed_body,
        context={
            "severity": severity_level(spec),
            "request_body": body or {},
        },
    )
    for assertion_result in assertion_results:
        if assertion_result.finding:
            findings.append(assertion_result.finding)
    if custom_note:
        findings.append(finding_from_custom_note(spec, custom_note))

    verdict = assess_with_findings(r.status_code, spec.expected_statuses,
                                   custom_note, findings)
    interesting_headers = {k: v for k, v in r.headers.items()
                           if k.lower() in {"x-request-id", "x-limit-per-second",
                                            "x-limit-per-day", "retry-after",
                                            "x-remaining-this-second",
                                            "x-remaining-today"}}

    print(f"[live] Status:   HTTP {r.status_code}")
    print(f"[live] Headers:  {interesting_headers}")
    print(f"[live] Body:     {redact(r.text, cfg.body_max_length)[:400]}")
    if custom_note:
        print(f"[live] Custom:   {custom_note}")
    print(f"[live] Verdict:  {verdict}")
    if verdict == "INCONCLUSIVE_STOP":
        print( "        ↳ 429 or 5xx detected. STOP all testing for >=10 min "
               "and investigate before continuing.")
    if verdict == "CANDIDATE_BUG":
        print( "        ↳ Inspect body manually, redact PII, and prepare a report.")

    ev = {**base_event,
          "mode":             "live",
          "observed_status":  r.status_code,
          "response_headers": interesting_headers,
          "response_body":    redact(r.text, cfg.body_max_length),
          "assertions":        [
              {"name": a.name, "passed": a.passed, "note": a.note}
              for a in assertion_results
          ],
          "findings":          [f.to_dict() for f in findings],
          "safety_observations": [
              f"{o.kind}: {o.evidence}" for o in client.monitor.observations
          ],
          "custom_note":      custom_note,
          "verdict":          verdict}
    log_event(ev, cfg.jsonl_log)
    return ev

"""Out-of-band detection planning and callback analysis.

This module deliberately does not send payloads to targets or poll external
services by itself. It builds non-destructive callback payload plans and turns
callback logs into evidence for authorized manual validation.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import hashlib
import json
import os
import re
from typing import Any, Iterable, Optional
from urllib.parse import urlparse

from apisec.findings import (
    CATEGORY_CHAINING,
    CONFIDENCE_HIGH,
    EXPLOITABILITY_CONDITIONAL,
    FINDING_TYPE_OBSERVATION,
    Finding,
    make_finding,
)


DEFAULT_HEADER_POINTS = (
    "User-Agent",
    "Referer",
    "X-Forwarded-Host",
    "X-Original-URL",
    "X-Callback-URL",
)
DEFAULT_PARAM_POINTS = ("url", "uri", "callback", "webhook", "redirect", "next", "return_url")


@dataclass
class OOBPayload:
    """One payload suggestion for authorized out-of-band validation."""

    kind: str
    injection_point: str
    payload: str
    purpose: str
    enabled_by_default: bool = True
    severity_hint: str = "medium"
    tags: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable payload representation."""
        return asdict(self)


@dataclass
class OOBCallback:
    """One observed OOB callback event."""

    canary: str
    interaction_type: str
    source: str
    raw: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable callback representation."""
        return asdict(self)


def build_oob_plan(
    target: str,
    canary_domain: str,
    *,
    scan_id: Optional[str] = None,
    header_points: Iterable[str] = DEFAULT_HEADER_POINTS,
    parameter_points: Iterable[str] = DEFAULT_PARAM_POINTS,
    polling_timeout_seconds: int = 180,
) -> dict[str, Any]:
    """Build a safe OOB payload plan without sending any network traffic."""
    domain = _clean_canary_domain(canary_domain)
    base = _scan_id(scan_id, target, domain)
    header_payloads = [
        OOBPayload(
            kind="blind-ssrf-header",
            injection_point=header,
            payload=f"https://{_label(base, header)}.{domain}/",
            purpose="Detect blind SSRF or server-side URL fetches caused by trusted callback headers.",
            tags=["ssrf", "headers", "callback"],
        )
        for header in header_points
    ]
    parameter_payloads = [
        OOBPayload(
            kind="blind-ssrf-parameter",
            injection_point=param,
            payload=f"https://{_label(base, param)}.{domain}/",
            purpose="Use only in parameters already discovered on in-scope endpoints.",
            tags=["ssrf", "params", "callback"],
        )
        for param in parameter_points
    ]
    blind_xss = OOBPayload(
        kind="blind-xss",
        injection_point="reflected-or-stored-text-field",
        payload=f'<img src="https://{base}-xss.{domain}/x" alt="">',
        purpose="Manual review payload for fields where stored HTML rendering is explicitly allowed by program rules.",
        enabled_by_default=False,
        severity_hint="high",
        tags=["xss", "manual", "requires-confirmation"],
    )
    xxe = OOBPayload(
        kind="blind-xxe",
        injection_point="xml-body",
        payload=(
            '<!DOCTYPE x [<!ENTITY apisec SYSTEM "https://'
            f'{base}-xxe.{domain}/xxe">]><x>&apisec;</x>'
        ),
        purpose="Manual XML parser review payload. Use only where XML body testing is in scope.",
        enabled_by_default=False,
        severity_hint="high",
        tags=["xxe", "manual", "requires-confirmation"],
    )
    command_review = OOBPayload(
        kind="blind-command-injection-review",
        injection_point="command-like-parameter",
        payload=f"{base}-cmd-review.{domain}",
        purpose=(
            "Review marker only. APISec does not generate shell execution syntax; "
            "manual command-injection testing needs explicit program authorization."
        ),
        enabled_by_default=False,
        severity_hint="high",
        tags=["command-injection", "manual", "no-shell-syntax"],
    )
    sql_time = OOBPayload(
        kind="blind-sqli-time-review",
        injection_point="query-or-body-parameter",
        payload="controlled time-delay comparison, max 3 seconds, one request only",
        purpose="Review plan marker for low-volume time-based SQLi validation.",
        enabled_by_default=False,
        severity_hint="high",
        tags=["sqli", "manual", "rate-limited"],
    )
    payloads = [*header_payloads, *parameter_payloads, blind_xss, xxe, command_review, sql_time]
    return {
        "kind": "oob-detection-plan",
        "target": target,
        "canary_domain": domain,
        "scan_id": base,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "polling_timeout_seconds": max(1, int(polling_timeout_seconds)),
        "payloads": [payload.to_dict() for payload in payloads],
        "enabled_payload_count": sum(1 for payload in payloads if payload.enabled_by_default),
        "manual_payload_count": sum(1 for payload in payloads if not payload.enabled_by_default),
        "safety_notes": [
            "The plan is not executed automatically.",
            "Disabled payloads require explicit in-scope confirmation.",
            "Command-injection entries are review markers and contain no shell syntax.",
        ],
    }


def analyze_callbacks(callbacks: Iterable[dict[str, Any] | str], plan: dict[str, Any]) -> dict[str, Any]:
    """Match OOB callback events against a previously generated payload plan."""
    canaries = _plan_canaries(plan)
    matched: list[OOBCallback] = []
    unmatched = 0
    for event in callbacks:
        raw = _event_to_dict(event)
        haystack = json.dumps(raw, sort_keys=True, ensure_ascii=False)
        found = next((canary for canary in canaries if canary in haystack), None)
        if not found:
            unmatched += 1
            continue
        matched.append(OOBCallback(
            canary=found,
            interaction_type=_interaction_type(raw),
            source=_source(raw),
            raw=raw,
        ))
    findings = findings_from_callbacks(matched, plan)
    return {
        "kind": "oob-callback-analysis",
        "target": plan.get("target"),
        "matched_callbacks": [callback.to_dict() for callback in matched],
        "unmatched_count": unmatched,
        "findings": [finding.to_dict() for finding in findings],
        "summary": {
            "matched": len(matched),
            "unmatched": unmatched,
            "finding_count": len(findings),
        },
    }


def build_interactsh_commands(
    *,
    server: Optional[str] = None,
    output_jsonl: str = "interactsh_callbacks.jsonl",
    poll_duration_seconds: int = 180,
) -> dict[str, Any]:
    """Return reproducible Interactsh CLI commands for optional OOB collection."""
    base = ["interactsh-client", "-json", "-o", output_jsonl]
    if server:
        base.extend(["-server", server])
    if poll_duration_seconds:
        base.extend(["-timeout", str(max(1, int(poll_duration_seconds)))])
    return {
        "tool": "interactsh-client",
        "start_command": " ".join(base),
        "analyze_note": "After the run, pass the JSONL events to load_callbacks_from_jsonl() and analyze_callbacks().",
        "output_jsonl": output_jsonl,
    }


def load_callbacks_from_jsonl(path: str) -> list[dict[str, Any]]:
    """Load Interactsh-style JSONL callback events from disk."""
    events: list[dict[str, Any]] = []
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            events.append(_event_to_dict(line))
    return events


def findings_from_callbacks(callbacks: Iterable[OOBCallback], plan: dict[str, Any]) -> list[Finding]:
    """Create conservative findings from confirmed OOB callbacks."""
    findings: list[Finding] = []
    for callback in callbacks:
        findings.append(make_finding(
            check="oob-callback",
            severity="high" if callback.interaction_type in {"http", "dns"} else "medium",
            title="Out-of-band callback observed",
            evidence=(
                f"Target {plan.get('target')} produced {callback.interaction_type} "
                f"callback for canary {callback.canary} from {callback.source}."
            ),
            recommendation=(
                "Correlate the callback with the exact request, then validate impact manually "
                "inside the bug bounty scope."
            ),
            category=CATEGORY_CHAINING,
            confidence=CONFIDENCE_HIGH,
            confidence_score=0.9,
            exploitability=EXPLOITABILITY_CONDITIONAL,
            finding_type=FINDING_TYPE_OBSERVATION,
            false_positive_notes="A callback confirms server interaction, not impact by itself.",
            metadata={"callback": callback.to_dict(), "plan_scan_id": plan.get("scan_id")},
        ))
    return findings


def write_oob_plan(plan: dict[str, Any], path: str) -> str:
    """Write an OOB plan to JSON with private permissions."""
    with open(path, "w") as f:
        json.dump(plan, f, indent=2, ensure_ascii=False)
        f.write("\n")
    _chmod_private(path)
    return path


def _clean_canary_domain(value: str) -> str:
    raw = str(value or "").strip()
    if "://" in raw:
        raw = urlparse(raw).netloc
    raw = raw.strip("/").lower()
    if not raw or "." not in raw:
        raise ValueError("canary_domain must be a DNS name, for example abc.oob.example")
    return raw


def _scan_id(scan_id: Optional[str], target: str, domain: str) -> str:
    if scan_id:
        return re.sub(r"[^a-z0-9-]", "-", scan_id.lower()).strip("-")[:40] or "apisec"
    digest = hashlib.sha1(f"{target}|{domain}".encode("utf-8")).hexdigest()[:12]
    return f"apisec-{digest}"


def _label(scan_id: str, value: str) -> str:
    clean = re.sub(r"[^a-z0-9]+", "-", value.lower()).strip("-")
    return f"{scan_id}-{clean[:28]}"


def _plan_canaries(plan: dict[str, Any]) -> set[str]:
    canaries: set[str] = set()
    for payload in plan.get("payloads") or []:
        text = str(payload.get("payload") or "")
        canaries.update(match.group(0).lower() for match in re.finditer(r"[a-z0-9-]+\.[a-z0-9.-]+", text.lower()))
    return canaries


def _event_to_dict(event: dict[str, Any] | str) -> dict[str, Any]:
    if isinstance(event, dict):
        return event
    text = str(event)
    try:
        parsed = json.loads(text)
        if isinstance(parsed, dict):
            return parsed
    except json.JSONDecodeError:
        pass
    return {"raw": text}


def _interaction_type(raw: dict[str, Any]) -> str:
    for key in ("protocol", "type", "interaction_type"):
        value = str(raw.get(key) or "").lower()
        if value:
            if "dns" in value:
                return "dns"
            if "http" in value:
                return "http"
            return value[:40]
    if "dns" in json.dumps(raw).lower():
        return "dns"
    return "http"


def _source(raw: dict[str, Any]) -> str:
    for key in ("remote_address", "remote_addr", "ip", "source", "client_ip"):
        if raw.get(key):
            return str(raw[key])
    return "unknown"


def _chmod_private(path: str) -> None:
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass

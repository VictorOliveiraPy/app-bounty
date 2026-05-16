"""Baseline diff for apisec JSON artifacts.

Compares already-generated reports only. This module never sends network
requests and is meant for retest/change detection.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import os
from typing import Any


SEVERITY_RANK = {
    "critical": 5,
    "high": 4,
    "medium": 3,
    "low": 2,
    "info": 1,
}


@dataclass
class DiffItem:
    fingerprint: str
    identity: str
    severity: str
    title: str
    check: str
    category: str
    source: str
    evidence: str


def diff_files(baseline_path: str, current_path: str,
               *, json_out: str | None = None,
               md_out: str | None = None) -> dict[str, Any]:
    baseline = _load_json(baseline_path)
    current = _load_json(current_path)
    result = diff_payloads(baseline, current)
    result["baseline_path"] = baseline_path
    result["current_path"] = current_path
    if json_out:
        write_json(result, json_out)
    if md_out:
        write_markdown(result, md_out)
    return result


def diff_payloads(baseline: dict[str, Any], current: dict[str, Any]) -> dict[str, Any]:
    before = _identity_map(extract_items(baseline))
    after = _identity_map(extract_items(current))
    before_keys = set(before)
    after_keys = set(after)

    added = [after[key] for key in sorted(after_keys - before_keys)]
    resolved = [before[key] for key in sorted(before_keys - after_keys)]
    unchanged = []
    evidence_changed: list[dict[str, Any]] = []
    severity_changed: list[dict[str, Any]] = []

    for identity in sorted(before_keys & after_keys):
        old = before[identity]
        new = after[identity]
        if old.severity != new.severity:
            severity_changed.append({
                "identity": identity,
                "before": _item_dict(old),
                "after": _item_dict(new),
                "direction": _severity_direction(old.severity, new.severity),
            })
        elif old.fingerprint != new.fingerprint:
            evidence_changed.append({
                "identity": identity,
                "before": _item_dict(old),
                "after": _item_dict(new),
            })
        else:
            unchanged.append(new)

    summary = {
        "added": len(added),
        "resolved": len(resolved),
        "unchanged": len(unchanged),
        "evidence_changed": len(evidence_changed),
        "severity_changed": len(severity_changed),
        "highest_added_severity": _highest([item.severity for item in added]),
    }
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "artifact_types": {
            "baseline": _artifact_type(baseline),
            "current": _artifact_type(current),
        },
        "summary": summary,
        "added": [_item_dict(item) for item in _sort_items(added)],
        "resolved": [_item_dict(item) for item in _sort_items(resolved)],
        "unchanged": [_item_dict(item) for item in _sort_items(unchanged)],
        "evidence_changed": evidence_changed,
        "severity_changed": severity_changed,
    }


def extract_items(payload: dict[str, Any]) -> list[DiffItem]:
    if isinstance(payload.get("findings"), list):
        return _extract_web_findings(payload) + _extract_audit_inventory(payload)
    if isinstance(payload.get("events"), list):
        return _extract_api_events(payload)
    if isinstance(payload.get("operations"), list):
        return _extract_openapi_operations(payload)
    return []


def write_json(result: dict[str, Any], path: str) -> str:
    with open(path, "w") as f:
        json.dump(result, f, indent=2, ensure_ascii=False)
        f.write("\n")
    _chmod_private(path)
    return path


def write_markdown(result: dict[str, Any], path: str) -> str:
    lines = [
        "# apisec — Baseline Diff",
        "",
        f"- **Baseline**: `{result.get('baseline_path', 'n/a')}`",
        f"- **Current**: `{result.get('current_path', 'n/a')}`",
        f"- **Generated at**: `{result['generated_at']}`",
        "",
        "## Summary",
        "",
        "| Metric | Count |",
        "|---|---:|",
    ]
    for key, value in result["summary"].items():
        lines.append(f"| {key} | {value} |")
    for section, title in (
        ("added", "Added Findings"),
        ("resolved", "Resolved Findings"),
        ("evidence_changed", "Evidence Changes"),
        ("severity_changed", "Severity Changes"),
    ):
        lines.extend(["", f"## {title}", ""])
        items = result.get(section) or []
        if not items:
            lines.append("None.")
            continue
        for item in items:
            if section == "severity_changed":
                before = item["before"]
                after = item["after"]
                lines.append(
                    f"- **{item['direction']}** `{item['identity']}`: "
                    f"{before.get('severity')} -> {after.get('severity')}"
                )
            elif section == "evidence_changed":
                before = item["before"]
                after = item["after"]
                lines.append(f"- **changed** `{item['identity']}`")
                if before.get("evidence"):
                    lines.append(f"  Before: {before['evidence']}")
                if after.get("evidence"):
                    lines.append(f"  After: {after['evidence']}")
            else:
                lines.append(
                    f"- **{item['severity'].upper()}** `{item['source']}` "
                    f"{item['title']} ({item['check']})"
                )
                if item.get("evidence"):
                    lines.append(f"  Evidence: {item['evidence']}")
    with open(path, "w") as f:
        f.write("\n".join(lines).rstrip() + "\n")
    _chmod_private(path)
    return path


def _extract_web_findings(payload: dict[str, Any]) -> list[DiffItem]:
    target = payload.get("target") or payload.get("final_url") or "web"
    out = []
    for finding in payload.get("findings") or []:
        identity = "|".join([
            "web",
            str(target),
            str(finding.get("check", "")),
            str(finding.get("title", "")),
        ])
        evidence = str(finding.get("evidence", ""))
        out.append(_make_item(identity, finding, source=str(target), evidence=evidence))
    return out


def _extract_audit_inventory(payload: dict[str, Any]) -> list[DiffItem]:
    out: list[DiffItem] = []
    target = payload.get("target") or payload.get("final_url") or "audit"
    crawl = payload.get("crawl") if isinstance(payload.get("crawl"), dict) else {}
    for url in (crawl.get("urls") or []):
        finding = {
            "severity": "info",
            "title": f"Crawled URL {url}",
            "check": "crawl-url",
            "category": "inventory",
            "evidence": str(url),
        }
        out.append(_make_item(f"audit-url|{target}|{url}", finding,
                              source=str(target), evidence=str(url)))
    for hint in payload.get("parameter_hints") or []:
        if not isinstance(hint, dict):
            continue
        name = str(hint.get("name") or "")
        category = str(hint.get("category") or "parameter")
        source = str(hint.get("source") or target)
        evidence = f"{name} ({category}) from {hint.get('context')} at {source}"
        finding = {
            "severity": "info",
            "title": f"Parameter hint {name}",
            "check": "parameter-hint",
            "category": category,
            "evidence": evidence,
        }
        out.append(_make_item(f"audit-param|{target}|{category}|{name}|{source}",
                              finding, source=str(target), evidence=evidence))
    for js in payload.get("javascript") or []:
        if not isinstance(js, dict):
            continue
        js_url = str(js.get("url") or "")
        for endpoint in js.get("endpoints") or []:
            evidence = f"{endpoint} discovered in {js_url}"
            finding = {
                "severity": "info",
                "title": f"JavaScript endpoint {endpoint}",
                "check": "javascript-endpoint",
                "category": "inventory",
                "evidence": evidence,
            }
            out.append(_make_item(f"audit-js-endpoint|{target}|{endpoint}",
                                  finding, source=str(target), evidence=evidence))
    for fp in payload.get("fingerprints") or []:
        if not isinstance(fp, dict):
            continue
        name = str(fp.get("name") or "")
        version = str(fp.get("version") or "")
        evidence = f"{name} {version}".strip()
        finding = {
            "severity": "info",
            "title": f"Technology fingerprint {evidence}",
            "check": "fingerprint",
            "category": "inventory",
            "evidence": evidence,
        }
        out.append(_make_item(f"audit-fingerprint|{target}|{name}|{version}",
                              finding, source=str(target), evidence=evidence))
    for hist in payload.get("historical_urls") or []:
        if not isinstance(hist, dict):
            continue
        url = str(hist.get("url") or "")
        evidence = f"{url} status={hist.get('status_code')} type={hist.get('mime_type')}"
        finding = {
            "severity": "info",
            "title": f"Historical URL {url}",
            "check": "history-url",
            "category": "inventory",
            "evidence": evidence,
        }
        out.append(_make_item(f"audit-history|{target}|{url}", finding,
                              source=str(target), evidence=evidence))
    response_diffs = payload.get("response_diffs") if isinstance(payload.get("response_diffs"), dict) else {}
    for diff in response_diffs.get("observations") or []:
        if not isinstance(diff, dict):
            continue
        url = str(diff.get("url") or "")
        param = str(diff.get("param") or "")
        evidence = f"{param} at {url}: {diff.get('reason')} similarity={diff.get('similarity')}"
        finding = {
            "severity": "info",
            "title": f"Response diff {param}",
            "check": "response-diff",
            "category": "inventory",
            "evidence": evidence,
        }
        out.append(_make_item(f"audit-response-diff|{target}|{param}|{url}",
                              finding, source=str(target), evidence=evidence))
    return out


def _extract_api_events(payload: dict[str, Any]) -> list[DiffItem]:
    out: list[DiffItem] = []
    for event in payload.get("events") or []:
        test_id = str(event.get("test_id") or event.get("name") or "event")
        if event.get("verdict") in {"CANDIDATE_BUG", "INCONCLUSIVE_STOP", "NETWORK_ERROR"}:
            finding = {
                "severity": _severity_from_guess(str(event.get("severity_guess", ""))),
                "title": f"{test_id} {event.get('verdict')}",
                "check": "api-event",
                "category": str(event.get("verdict")),
                "evidence": str(event.get("observed_status") or event.get("error") or ""),
            }
            identity = f"api|{test_id}|{event.get('verdict')}"
            out.append(_make_item(identity, finding, source=test_id,
                                  evidence=finding["evidence"]))
        for finding in event.get("findings") or []:
            identity = "|".join([
                "api",
                test_id,
                str(finding.get("check", "")),
                str(finding.get("title", "")),
            ])
            out.append(_make_item(identity, finding, source=test_id,
                                  evidence=str(finding.get("evidence", ""))))
    return out


def _extract_openapi_operations(payload: dict[str, Any]) -> list[DiffItem]:
    out = []
    for op in payload.get("operations") or []:
        risk = max((r.get("severity", "info") for r in op.get("risk_notes") or []),
                   key=lambda s: SEVERITY_RANK.get(str(s).lower(), 0),
                   default="info")
        finding = {
            "severity": risk,
            "title": f"{op.get('method')} {op.get('path')}",
            "check": "openapi-operation",
            "category": "inventory",
            "evidence": "; ".join(r.get("note", "") for r in op.get("risk_notes") or []),
        }
        identity = f"openapi|{op.get('method')}|{op.get('path')}"
        out.append(_make_item(identity, finding, source="openapi",
                              evidence=finding["evidence"]))
    return out


def _make_item(identity: str, finding: dict[str, Any], *, source: str,
               evidence: str) -> DiffItem:
    severity = str(finding.get("severity", "info")).lower()
    check = str(finding.get("check", "unknown"))
    title = str(finding.get("title", "untitled"))
    category = str(finding.get("category", "unknown"))
    fingerprint = _fingerprint(identity, evidence)
    item = DiffItem(
        fingerprint=fingerprint,
        identity=identity,
        severity=severity,
        title=title,
        check=check,
        category=category,
        source=source,
        evidence=evidence,
    )
    return item


def _item_dict(item: DiffItem) -> dict[str, Any]:
    return {
        "fingerprint": item.fingerprint,
        "identity": item.identity,
        "severity": item.severity,
        "title": item.title,
        "check": item.check,
        "category": item.category,
        "source": item.source,
        "evidence": item.evidence,
    }


def _fingerprint(identity: str, evidence: str) -> str:
    return hashlib.sha256(f"{identity}|{evidence}".encode("utf-8")).hexdigest()[:24]


def _identity_map(items: list[DiffItem]) -> dict[str, DiffItem]:
    out: dict[str, DiffItem] = {}
    counts: dict[str, int] = {}
    for item in items:
        base_identity = item.identity
        counts[base_identity] = counts.get(base_identity, 0) + 1
        if base_identity in out:
            item.identity = f"{base_identity}|occurrence:{counts[base_identity]}"
            item.fingerprint = _fingerprint(item.identity, item.evidence)
        out[item.identity] = item
    return out


def _load_json(path: str) -> dict[str, Any]:
    with open(path) as f:
        payload = json.load(f)
    if not isinstance(payload, dict):
        raise ValueError(f"{path}: expected JSON object")
    return payload


def _sort_items(items: list[DiffItem]) -> list[DiffItem]:
    return sorted(
        items,
        key=lambda item: (SEVERITY_RANK.get(item.severity, 0), item.title),
        reverse=True,
    )


def _highest(severities: list[str]) -> str | None:
    if not severities:
        return None
    return max(severities, key=lambda s: SEVERITY_RANK.get(str(s).lower(), 0))


def _severity_direction(before: str, after: str) -> str:
    old = SEVERITY_RANK.get(before, 0)
    new = SEVERITY_RANK.get(after, 0)
    if new > old:
        return "worsened"
    if new < old:
        return "improved"
    return "changed"


def _severity_from_guess(guess: str) -> str:
    prefix = guess.upper().split("-", 1)[0]
    return {
        "P1": "high",
        "P2": "medium",
        "P3": "low",
        "P4": "info",
        "P5": "info",
    }.get(prefix, "info")


def _artifact_type(payload: dict[str, Any]) -> str:
    if "findings" in payload:
        return "web_scan"
    if "events" in payload:
        return "api_report"
    if "operations" in payload:
        return "openapi_inventory"
    return "unknown"


def _chmod_private(path: str) -> None:
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass

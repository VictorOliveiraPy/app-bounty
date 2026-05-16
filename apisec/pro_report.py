"""Professional bug bounty workflow report exporters."""
from __future__ import annotations

from datetime import datetime, timezone
import html
import json
import os
from typing import Any, Iterable

from apisec.findings import Finding, SEVERITY_RANK, sort_findings
from apisec.vuln_chaining import estimate_cvss


def render_platform_report(finding: Finding | dict[str, Any], *, platform: str = "bugcrowd") -> str:
    """Render one finding as a Bugcrowd/HackerOne-ready Markdown draft."""
    item = _as_dict(finding)
    cvss = estimate_cvss(item)
    title = _impact_title(item)
    affected = _affected_asset(item)
    request = item.get("curl_command") or "Add the exact HTTP request used to validate this finding."
    platform_label = "HackerOne" if platform.lower() in {"hackerone", "h1"} else "Bugcrowd"
    return "\n".join([
        f"# {platform_label} Submission Draft",
        "",
        "## Title",
        title,
        "",
        "## Summary",
        str(item.get("title") or "Security finding requiring review."),
        "",
        "## Affected Asset",
        affected,
        "",
        "## Severity",
        f"{cvss['severity'].upper()} ({cvss['score']}) - {cvss['vector_hint']}",
        "",
        "## Prerequisites",
        "Authorized test account(s), in-scope target, and permission for the selected test type.",
        "",
        "## Steps to Reproduce",
        "1. Confirm the affected asset is in scope.",
        "2. Send the request below using an account you control.",
        "3. Observe the evidence described in the Evidence section.",
        "4. Stop testing if the action changes state or accesses data outside your authorization.",
        "",
        "## Evidence",
        str(item.get("evidence") or "n/a"),
        "",
        "## Proof of Concept",
        "```bash",
        str(request),
        "```",
        "",
        "## Impact Statement",
        _impact_statement(item, cvss),
        "",
        "## Suggested Remediation",
        str(item.get("recommendation") or "Apply server-side validation and authorization checks."),
        "",
        "## References",
        _references(item),
        "",
    ])


def render_dashboard_html(findings: Iterable[Finding | dict[str, Any]], *, title: str = "APISec Dashboard") -> str:
    """Render a compact interactive HTML dashboard with severity filters."""
    rows = []
    normalized = [_as_dict(item) for item in findings]
    normalized.sort(key=lambda item: SEVERITY_RANK.get(str(item.get("severity") or "info"), 0), reverse=True)
    for item in normalized:
        sev = html.escape(str(item.get("severity") or "info"))
        rows.append(
            "<tr data-severity=\"{sev}\">"
            "<td><span class=\"badge {sev}\">{sev}</span></td>"
            "<td>{title}</td><td>{check}</td><td>{confidence}</td><td>{evidence}</td>"
            "</tr>".format(
                sev=sev,
                title=html.escape(str(item.get("title") or "")),
                check=html.escape(str(item.get("check") or "")),
                confidence=html.escape(str(item.get("confidence") or "")),
                evidence=html.escape(str(item.get("evidence") or ""))[:800],
            )
        )
    buttons = "".join(
        f'<button type="button" onclick="filterSeverity(\'{sev}\')">{sev.upper()}</button>'
        for sev in ("all", "critical", "high", "medium", "low", "info")
    )
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html.escape(title)}</title>
<style>
body {{ font-family: system-ui, -apple-system, Segoe UI, sans-serif; margin: 24px; color: #172026; background: #f7f8fa; }}
header {{ margin-bottom: 16px; }}
button {{ margin: 0 6px 8px 0; padding: 7px 10px; border: 1px solid #b8c0cc; background: white; border-radius: 6px; cursor: pointer; }}
table {{ width: 100%; border-collapse: collapse; background: white; border: 1px solid #d9dee7; }}
th, td {{ text-align: left; vertical-align: top; padding: 10px; border-bottom: 1px solid #edf0f5; font-size: 14px; }}
th {{ background: #eef2f7; }}
.badge {{ display: inline-block; min-width: 72px; text-align: center; border-radius: 4px; padding: 3px 6px; color: white; font-weight: 700; font-size: 12px; }}
.critical {{ background: #8b1d1d; }} .high {{ background: #b64018; }} .medium {{ background: #8a6500; }} .low {{ background: #2f6f8f; }} .info {{ background: #56616f; }}
</style>
</head>
<body>
<header>
<h1>{html.escape(title)}</h1>
<p>Generated at {datetime.now(timezone.utc).isoformat()} - {len(normalized)} finding(s)</p>
<div>{buttons}</div>
</header>
<table>
<thead><tr><th>Severity</th><th>Title</th><th>Check</th><th>Confidence</th><th>Evidence</th></tr></thead>
<tbody>{''.join(rows) if rows else '<tr><td colspan="5">No findings.</td></tr>'}</tbody>
</table>
<script>
function filterSeverity(sev) {{
  document.querySelectorAll('tbody tr').forEach(row => {{
    row.style.display = sev === 'all' || row.dataset.severity === sev ? '' : 'none';
  }});
}}
</script>
</body>
</html>
"""


def export_jira_json(findings: Iterable[Finding | dict[str, Any]]) -> dict[str, Any]:
    """Export findings as Jira issue JSON payloads."""
    issues = []
    for item in sort_findings([_to_finding(finding) for finding in findings]):
        data = item.to_dict()
        issues.append({
            "fields": {
                "summary": _impact_title(data),
                "description": render_platform_report(data, platform="jira"),
                "labels": ["apisec", str(data.get("severity") or "info"), str(data.get("check") or "security")],
            }
        })
    return {"issues": issues}


def export_github_issue_markdown(findings: Iterable[Finding | dict[str, Any]]) -> str:
    """Export findings as a GitHub Issues-friendly Markdown checklist."""
    lines = ["# APISec Findings", ""]
    for item in [_as_dict(finding) for finding in findings]:
        lines.extend([
            f"## [{str(item.get('severity') or 'info').upper()}] {item.get('title')}",
            "",
            f"- Check: `{item.get('check')}`",
            f"- Confidence: {item.get('confidence')}",
            f"- Evidence: {item.get('evidence')}",
            f"- Remediation: {item.get('recommendation')}",
            "",
        ])
    return "\n".join(lines).rstrip() + "\n"


def write_text(path: str, content: str) -> str:
    """Write report text with private permissions."""
    with open(path, "w") as f:
        f.write(content)
    _chmod_private(path)
    return path


def write_json(path: str, content: dict[str, Any]) -> str:
    """Write report JSON with private permissions."""
    with open(path, "w") as f:
        json.dump(content, f, indent=2, ensure_ascii=False)
        f.write("\n")
    _chmod_private(path)
    return path


def _as_dict(finding: Finding | dict[str, Any]) -> dict[str, Any]:
    return finding.to_dict() if isinstance(finding, Finding) else dict(finding)


def _to_finding(finding: Finding | dict[str, Any]) -> Finding:
    if isinstance(finding, Finding):
        return finding
    item = dict(finding)
    return Finding(
        check=str(item.get("check") or "security"),
        severity=str(item.get("severity") or "info"),
        title=str(item.get("title") or "Security finding"),
        evidence=str(item.get("evidence") or ""),
        recommendation=str(item.get("recommendation") or ""),
        category=str(item.get("category") or "hardening issue"),
        confidence=str(item.get("confidence") or "medium"),
        confidence_score=float(item.get("confidence_score") or 0.5),
    )


def _impact_title(item: dict[str, Any]) -> str:
    sev = str(item.get("severity") or "info").upper()
    title = str(item.get("title") or "Security finding")
    return f"[{sev}] {title}"


def _affected_asset(item: dict[str, Any]) -> str:
    metadata = item.get("metadata") if isinstance(item.get("metadata"), dict) else {}
    return str(metadata.get("affected") or metadata.get("url") or item.get("url") or "See evidence")


def _impact_statement(item: dict[str, Any], cvss: dict[str, Any]) -> str:
    if cvss["severity"] in {"high", "critical"}:
        return "This may allow unauthorized access or meaningful security impact if the evidence is confirmed in scope."
    if cvss["severity"] == "medium":
        return "This can weaken security controls and may become higher impact when chained with related issues."
    return "This is primarily hardening or informational unless additional impact is demonstrated."


def _references(item: dict[str, Any]) -> str:
    refs = item.get("references") or []
    owasp = item.get("owasp") or []
    cwe = item.get("cwe") or []
    merged = [*refs, *owasp, *cwe]
    if not merged:
        return "- OWASP Web Security Testing Guide\n- OWASP API Security Top 10"
    return "\n".join(f"- {ref}" for ref in merged)


def _chmod_private(path: str) -> None:
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass

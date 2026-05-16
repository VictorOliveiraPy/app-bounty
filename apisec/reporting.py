"""JSONL -> Markdown/HTML/enriched JSON report generator."""
from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timezone
import html
import json
import os

from apisec.eventlog import read_events


VERDICT_ORDER = ["CANDIDATE_BUG", "INCONCLUSIVE", "INCONCLUSIVE_STOP",
                 "NETWORK_ERROR", "NORMAL", "DRY_RUN"]


def render(jsonl_file: str, out_file: str) -> str:
    events = read_events(jsonl_file)
    if not events:
        body = f"# Report\n\nNo events found in `{jsonl_file}`.\n"
        with open(out_file, "w") as f:
            f.write(body)
        _chmod_private(out_file)
        return out_file

    by_verdict = _group_by_verdict(events)
    lines: list[str] = [
        "# apisec — Test Report\n",
        f"Generated from `{jsonl_file}` ({len(events)} events).\n",
        "## Summary\n",
        "| Verdict | Count |",
        "|---|---|",
    ]
    for v in VERDICT_ORDER:
        if v in by_verdict:
            lines.append(f"| **{v}** | {len(by_verdict[v])} |")
    for v in by_verdict:
        if v not in VERDICT_ORDER:
            lines.append(f"| {v} | {len(by_verdict[v])} |")
    lines.append("")

    finding_summary = _finding_summary(events)
    if finding_summary:
        lines.extend([
            "## Structured Findings Summary\n",
            "| Severity | Count |",
            "|---|---|",
        ])
        for severity in ("critical", "high", "medium", "low", "info"):
            if severity in finding_summary:
                lines.append(f"| **{severity.upper()}** | {finding_summary[severity]} |")
        lines.append("")

    for v in VERDICT_ORDER + [k for k in by_verdict if k not in VERDICT_ORDER]:
        if v not in by_verdict:
            continue
        lines.append(f"## {v}\n")
        for ev in by_verdict[v]:
            lines.extend(_render_event(ev))
            lines.append("")

    with open(out_file, "w") as f:
        f.write("\n".join(lines))
    _chmod_private(out_file)
    return out_file


def render_json(jsonl_file: str, out_file: str) -> str:
    events = read_events(jsonl_file)
    summary: dict[str, int] = defaultdict(int)
    for ev in events:
        summary[ev.get("verdict", "UNKNOWN")] += 1
    payload = {
        "source": jsonl_file,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "event_count": len(events),
        "summary": dict(summary),
        "findings_summary": _finding_summary(events),
        "run_quality": _run_quality(events),
        "events": events,
    }
    with open(out_file, "w") as f:
        json.dump(payload, f, indent=2, ensure_ascii=False)
        f.write("\n")
    _chmod_private(out_file)
    return out_file


def render_html(jsonl_file: str, out_file: str) -> str:
    events = read_events(jsonl_file)
    by_verdict = _group_by_verdict(events)
    rows = []
    for verdict in VERDICT_ORDER + [k for k in by_verdict if k not in VERDICT_ORDER]:
        if verdict in by_verdict:
            rows.append(f"<tr><td>{html.escape(verdict)}</td><td>{len(by_verdict[verdict])}</td></tr>")

    sections = []
    for verdict in VERDICT_ORDER + [k for k in by_verdict if k not in VERDICT_ORDER]:
        if verdict not in by_verdict:
            continue
        for ev in by_verdict[verdict]:
            findings = "".join(_finding_html(f) for f in ev.get("findings") or [])
            sections.append(f"""
            <section class="event">
              <h3>{html.escape(str(ev.get('test_id')))} — {html.escape(str(ev.get('name')))}</h3>
              <p><strong>Verdict:</strong> {html.escape(verdict)}</p>
              <p><strong>Mode:</strong> {html.escape(str(ev.get('mode')))}</p>
              <p><strong>Method/URL:</strong> <code>{html.escape(str(ev.get('method')))} {html.escape(str(ev.get('url')))}</code></p>
              <p><strong>OWASP:</strong> {html.escape(str(ev.get('owasp')))}</p>
              <p><strong>Severity guess:</strong> {html.escape(str(ev.get('severity_guess')))}</p>
              <p><strong>Classification:</strong> <code>{html.escape(json.dumps(ev.get('classification', {}), ensure_ascii=False))}</code></p>
              {findings or '<p>No structured findings logged for this event.</p>'}
            </section>
            """)

    body = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>apisec API/BAC Report</title>
  <style>
    body {{ font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, sans-serif; margin: 32px; color: #172026; }}
    table {{ border-collapse: collapse; margin: 16px 0; }}
    td, th {{ border: 1px solid #d7dde2; padding: 8px 10px; }}
    .event {{ max-width: 1000px; border-left: 4px solid #667085; padding: 12px 16px; margin: 20px 0; background: #f8fafc; }}
    .finding {{ background: white; border: 1px solid #d7dde2; padding: 10px 12px; margin: 10px 0; }}
    code {{ white-space: pre-wrap; word-break: break-word; }}
  </style>
</head>
<body>
  <h1>apisec API/BAC Report</h1>
  <p>Generated from <code>{html.escape(jsonl_file)}</code> ({len(events)} events).</p>
  <h2>Summary</h2>
  <table><tbody>{''.join(rows) or '<tr><td>No events</td><td>0</td></tr>'}</tbody></table>
  <h2>Events</h2>
  {''.join(sections) or '<p>No events found.</p>'}
</body>
</html>
"""
    with open(out_file, "w") as f:
        f.write(body)
    _chmod_private(out_file)
    return out_file


def _chmod_private(path: str) -> None:
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def _group_by_verdict(events: list[dict]) -> dict[str, list[dict]]:
    by_verdict: dict[str, list[dict]] = defaultdict(list)
    for ev in events:
        by_verdict[ev.get("verdict", "UNKNOWN")].append(ev)
    return by_verdict


def _finding_summary(events: list[dict]) -> dict[str, int]:
    summary: dict[str, int] = defaultdict(int)
    for ev in events:
        for finding in ev.get("findings") or []:
            summary[str(finding.get("severity", "unknown")).lower()] += 1
    return dict(summary)


def _run_quality(events: list[dict]) -> dict[str, int]:
    out: dict[str, int] = defaultdict(int)
    for ev in events:
        mode = ev.get("mode", "unknown")
        verdict = ev.get("verdict", "UNKNOWN")
        out[f"mode:{mode}"] += 1
        out[f"verdict:{verdict}"] += 1
        if verdict == "CANDIDATE_BUG":
            out["candidate_bug_events"] += 1
        if verdict == "INCONCLUSIVE_STOP":
            out["safety_stop_events"] += 1
        out["structured_findings"] += len(ev.get("findings") or [])
    return dict(out)


def _render_event(ev: dict) -> list[str]:
    out = []
    out.append(f"### {ev.get('test_id')} — {ev.get('name')}")
    out.append("")
    out.append(f"- **Timestamp**: {ev.get('ts')}")
    out.append(f"- **OWASP**: {ev.get('owasp')}")
    out.append(f"- **Severity guess**: {ev.get('severity_guess')}")
    out.append(f"- **Mode**: {ev.get('mode')}")
    out.append(f"- **Protocol**: {ev.get('protocol', 'rest')}")
    out.append(f"- **Method/URL**: `{ev.get('method')} {ev.get('url')}`")
    out.append(f"- **Token from account**: {ev.get('token_label')}")
    out.append(f"- **Target account**: {ev.get('target_account')}")
    out.append(f"- **Expected statuses**: {ev.get('expected_statuses')}")
    if ev.get("classification"):
        out.append("- **Classification**:")
        out.append("")
        out.append("  ```json")
        out.append("  " + json.dumps(ev.get("classification"), ensure_ascii=False, indent=2)
                   .replace("\n", "\n  "))
        out.append("  ```")
    if ev.get("remediation"):
        out.append(f"- **Remediation**: {ev.get('remediation')}")
    if ev.get("reproducibility"):
        out.append(f"- **Reproducibility**: {ev.get('reproducibility')}")
    if ev.get("observed_status") is not None:
        out.append(f"- **Observed status**: {ev.get('observed_status')}")
    if ev.get("custom_note"):
        out.append(f"- **Custom note**: {ev.get('custom_note')}")
    if ev.get("response_headers"):
        out.append(f"- **Response headers (subset)**: {ev.get('response_headers')}")
    if ev.get("assertions"):
        out.append(f"- **Assertions**: {ev.get('assertions')}")
    if ev.get("response_body"):
        out.append("- **Response body (redacted)**:")
        out.append("")
        out.append("  ```")
        out.append("  " + (ev.get("response_body") or "").replace("\n", "\n  "))
        out.append("  ```")
    for finding in ev.get("findings") or []:
        out.append("")
        out.append(f"#### Finding — {finding.get('title')}")
        out.append(f"- **Category**: {finding.get('category')}")
        out.append(f"- **Confidence**: {finding.get('confidence')} ({finding.get('confidence_score')})")
        out.append(f"- **Exploitability**: {finding.get('exploitability')}")
        out.append(f"- **CWE**: {finding.get('cwe')}")
        out.append(f"- **OWASP**: {finding.get('owasp')}")
        out.append(f"- **Bugcrowd VRT**: {finding.get('bugcrowd_vrt')}")
        out.append(f"- **Evidence**: {finding.get('evidence')}")
        out.append(f"- **Recommendation**: {finding.get('recommendation')}")
    return out


def _finding_html(finding: dict) -> str:
    return f"""
    <div class="finding">
      <h4>{html.escape(str(finding.get('severity', '')).upper())} — {html.escape(str(finding.get('title')))}</h4>
      <p><strong>Category:</strong> {html.escape(str(finding.get('category')))}</p>
      <p><strong>Confidence:</strong> {html.escape(str(finding.get('confidence')))} ({html.escape(str(finding.get('confidence_score')))})</p>
      <p><strong>Exploitability:</strong> {html.escape(str(finding.get('exploitability')))}</p>
      <p><strong>CWE:</strong> {html.escape(str(finding.get('cwe')))}</p>
      <p><strong>OWASP:</strong> {html.escape(str(finding.get('owasp')))}</p>
      <p><strong>Bugcrowd VRT:</strong> {html.escape(str(finding.get('bugcrowd_vrt')))}</p>
      <p><strong>Evidence:</strong> <code>{html.escape(str(finding.get('evidence')))}</code></p>
      <p><strong>Recommendation:</strong> {html.escape(str(finding.get('recommendation')))}</p>
    </div>
    """

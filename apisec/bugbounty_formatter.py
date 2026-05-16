"""Bug bounty platform-oriented Markdown export."""
from __future__ import annotations

from pathlib import Path
import os

from apisec.audit import AuditResult
from apisec.findings import Finding


def write_bugbounty_reports(result: AuditResult, *, formats: list[str],
                            output_prefix: str = "audit") -> dict[str, str]:
    """Write Bugcrowd/HackerOne oriented reports requested by the user."""
    written: dict[str, str] = {}
    selected = set(formats)
    if "all" in selected:
        selected.update({"bugcrowd", "hackerone"})
    if "bugcrowd" in selected:
        path = f"{output_prefix}_bugcrowd.md"
        Path(path).write_text(render_bugcrowd(result), encoding="utf-8")
        _chmod_private(path)
        written["bugcrowd"] = path
    if "hackerone" in selected:
        path = f"{output_prefix}_hackerone.md"
        Path(path).write_text(render_hackerone(result), encoding="utf-8")
        _chmod_private(path)
        written["hackerone"] = path
    return written


def render_bugcrowd(result: AuditResult) -> str:
    """Render a Bugcrowd-style Markdown report."""
    return _render_platform(result, platform="Bugcrowd")


def render_hackerone(result: AuditResult) -> str:
    """Render a HackerOne-style Markdown report."""
    return _render_platform(result, platform="HackerOne")


def _render_platform(result: AuditResult, *, platform: str) -> str:
    actionable = [
        finding for finding in result.findings
        if finding.finding_type in {"vulnerability", "observation"}
    ]
    lines = [
        f"# {platform} Submission Draft",
        "",
        f"Target: `{result.final_url or result.target}`",
        "",
        "This is a draft generated from an authorized apisec audit. Manually verify impact before submitting.",
        "",
    ]
    if not actionable:
        lines.extend(["No actionable findings were generated.", ""])
        return "\n".join(lines)
    for index, finding in enumerate(actionable, start=1):
        lines.extend(_finding_section(index, finding))
    return "\n".join(lines).rstrip() + "\n"


def _finding_section(index: int, finding: Finding) -> list[str]:
    lines = [
        f"## {index}. {finding.title}",
        "",
        "### Summary",
        finding.evidence,
        "",
        "### Severity",
        finding.severity.upper(),
        "",
        "### Type",
        finding.finding_type,
        "",
        "### Steps to Reproduce",
    ]
    if finding.curl_command:
        lines.extend([
            "1. Run the following request in an authorized test environment:",
            "",
            "```bash",
            finding.curl_command,
            "```",
        ])
    else:
        lines.append("1. Open the affected URL or review the evidence shown above.")
    lines.extend([
        "",
        "### Impact",
        _impact_for(finding),
        "",
        "### Remediation",
        finding.recommendation,
        "",
        "### Notes",
        finding.false_positive_notes or "Manually validate exploitability and program eligibility before submitting.",
        "",
    ])
    return lines


def _impact_for(finding: Finding) -> str:
    if finding.finding_type == "vulnerability":
        return "Potential security impact indicated by the finding evidence. Confirm business impact before submission."
    if finding.check == "parameter-discovery":
        return "Potential authorization, redirect, file-handling, or debug review lead depending on application behavior."
    if finding.check == "history":
        return "Historical exposure may indicate forgotten sensitive paths if they still exist on the live target."
    if finding.check == "response-diff":
        return "Response changes may indicate object-level authorization or data-minimization issues after manual validation."
    return "Observation that may require chaining or manual validation to become reportable."


def _chmod_private(path: str) -> None:
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass

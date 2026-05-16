"""Combined advanced planning for APISec modules."""
from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from typing import Any, Optional
from urllib.parse import urlparse

from apisec.api_focus import analyze_api_focus
from apisec.api_security import analyze_api_security
from apisec.browser_automation import build_browser_crawl_plan
from apisec.compliance import check_safe_harbor
from apisec.critical_focus import analyze_critical_focus
from apisec.idor_access_control import build_idor_plan_from_openapi, build_idor_probe_plan
from apisec.oob_detection import build_oob_plan
from apisec.openapi import import_openapi
from apisec.recon import build_recon_plan
from apisec.smart_fuzzing import build_fuzzing_plan
from apisec.vuln_chaining import build_chains


def build_advanced_plan(
    target: str,
    *,
    openapi_spec: Optional[str] = None,
    canary_domain: Optional[str] = None,
    jwt_token: Optional[str] = None,
    scope_domains: Optional[list[str]] = None,
    authorization_confirmed: bool = False,
    budget: int = 1000,
) -> dict[str, Any]:
    """Build a combined safe plan across the advanced modules."""
    inventory = import_openapi(openapi_spec) if openapi_spec else None
    api_security = analyze_api_security(openapi_spec, jwt_token=jwt_token) if openapi_spec else None
    urls = [target]
    if inventory:
        urls.extend(_absolute_url(target, str(op.get("path") or "")) for op in inventory.get("operations") or [])
    api_focus = analyze_api_focus(
        target,
        urls,
        inventory=inventory,
        jwt_token=jwt_token if not api_security else None,
    )
    critical_focus = analyze_critical_focus(
        target,
        urls,
        inventory=inventory,
        api_focus=api_focus,
    )
    idor = build_idor_plan_from_openapi(inventory) if inventory else build_idor_probe_plan(urls)
    fuzzing = build_fuzzing_plan(target, urls, budget=min(250, max(25, budget // 4)))
    oob = build_oob_plan(target, canary_domain, polling_timeout_seconds=180) if canary_domain else None
    findings = api_security.get("findings", []) if api_security else []
    if not api_security:
        findings.extend(api_focus.to_dict().get("findings") or [])
    chains = build_chains(findings)
    actions = [
        {"method": probe.get("method", "GET"), "url": probe.get("url", target)}
        for probe in fuzzing.get("probes", [])[:50]
    ]
    compliance = check_safe_harbor(
        target,
        actions,
        scope_domains=scope_domains or [],
        authorization_confirmed=authorization_confirmed,
        request_budget=budget,
    )
    return {
        "kind": "apisec-advanced-plan",
        "target": target,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "passive": True,
        "inventory": inventory,
        "api_security": api_security,
        "api_focus": api_focus.to_dict(),
        "critical_focus": critical_focus.to_dict(),
        "oob_detection": oob,
        "idor_access_control": idor,
        "browser_automation": build_browser_crawl_plan(target),
        "recon": build_recon_plan(target),
        "smart_fuzzing": fuzzing,
        "vulnerability_chains": [chain.to_dict() for chain in chains],
        "compliance": compliance,
        "summary": {
            "api_findings": len(findings),
            "api_focus_endpoints": len(api_focus.endpoints),
            "api_focus_categories": api_focus.category_counts,
            "critical_focus_candidates": len(critical_focus.candidates),
            "critical_focus_scenarios": critical_focus.scenario_counts,
            "idor_candidates": idor.get("candidate_count", 0),
            "fuzzing_probes": fuzzing.get("probe_count", 0),
            "oob_payloads": len((oob or {}).get("payloads") or []),
            "chains": len(chains),
            "compliance_allowed": compliance.get("allowed"),
        },
    }


def write_advanced_json(plan: dict[str, Any], path: str) -> str:
    """Write an advanced plan JSON artifact with private permissions."""
    with open(path, "w") as f:
        json.dump(plan, f, indent=2, ensure_ascii=False)
        f.write("\n")
    _chmod_private(path)
    return path


def write_advanced_markdown(plan: dict[str, Any], path: str) -> str:
    """Write an advanced plan Markdown artifact."""
    summary = plan.get("summary") or {}
    lines = [
        "# APISec Advanced Safe Plan",
        "",
        f"- **Target**: `{plan.get('target')}`",
        f"- **Generated at**: `{plan.get('generated_at')}`",
        "- **Mode**: passive planning, no exploit traffic executed",
        "",
        "## Summary",
        "",
        f"- API findings: {summary.get('api_findings', 0)}",
        f"- API focus endpoints: {summary.get('api_focus_endpoints', 0)}",
        f"- Critical focus candidates: {summary.get('critical_focus_candidates', 0)}",
        f"- IDOR candidates: {summary.get('idor_candidates', 0)}",
        f"- Fuzzing probes planned: {summary.get('fuzzing_probes', 0)}",
        f"- OOB payloads planned: {summary.get('oob_payloads', 0)}",
        f"- Vulnerability chains: {summary.get('chains', 0)}",
        f"- Compliance allowed: {summary.get('compliance_allowed')}",
        "",
        "## Safety",
        "",
        "This artifact is a plan. It avoids destructive actions and requires authorization before execution.",
    ]
    api_focus = plan.get("api_focus") or {}
    if api_focus.get("category_counts"):
        lines.extend(["", "## API Focus Categories", ""])
        lines.extend(["| Category | Endpoints |", "|---|---:|"])
        for category, count in api_focus.get("category_counts", {}).items():
            lines.append(f"| `{category}` | {count} |")
    if api_focus.get("safe_probe_plan"):
        lines.extend(["", "## Safe API Probe Plan", ""])
        for probe in api_focus["safe_probe_plan"][:80]:
            lines.append(f"- **{probe['category']}** `{probe['method']} {probe['url']}`: {probe['purpose']}")
    critical_focus = plan.get("critical_focus") or {}
    if critical_focus.get("scenario_counts"):
        lines.extend(["", "## Critical Focus Scenarios", ""])
        lines.extend(["| Scenario | Candidates |", "|---|---:|"])
        for scenario, count in critical_focus.get("scenario_counts", {}).items():
            lines.append(f"| `{scenario}` | {count} |")
    if critical_focus.get("safe_probe_plan"):
        lines.extend(["", "## Critical Manual Probe Plan", ""])
        for probe in critical_focus["safe_probe_plan"][:80]:
            lines.append(f"- **{probe['scenario']}** `{probe['method']} {probe['url']}`: {probe['purpose']}")
    compliance = plan.get("compliance") or {}
    if compliance.get("issues"):
        lines.extend(["", "## Compliance Issues", ""])
        for issue in compliance["issues"]:
            lines.append(f"- **{issue.get('severity', '').upper()}** {issue.get('message')}")
    with open(path, "w") as f:
        f.write("\n".join(lines).rstrip() + "\n")
    _chmod_private(path)
    return path


def _chmod_private(path: str) -> None:
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def _absolute_url(target: str, path: str) -> str:
    if "://" in path:
        return path
    parsed = urlparse(target if "://" in target else f"https://{target}")
    root = f"{parsed.scheme}://{parsed.netloc}"
    return root + (path if path.startswith("/") else f"/{path}")

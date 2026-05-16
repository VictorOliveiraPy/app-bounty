"""Provider-free authorized web audit orchestration."""
from __future__ import annotations

import asyncio
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import html
import json
import os
import uuid
from typing import Iterable, Optional
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

from apisec.api_focus import ApiFocusAnalysis, analyze_api_focus
from apisec.auto_fuzz import AutoFuzzResult, run_auto_fuzz_fallback
from apisec.critical_focus import (
    CriticalFocusAnalysis,
    analyze_critical_focus,
    attach_probe_results,
    run_critical_focus_probes,
)
from apisec.crawler import CrawlResult, LightCrawler
from apisec.curl import generate_curl_command
from apisec.fingerprinter import TechFingerprint, detect_technologies, findings_from_fingerprints
from apisec.findings import (
    CATEGORY_CHAINING,
    CATEGORY_EXPLOITABLE,
    CONFIDENCE_MEDIUM,
    EXPLOITABILITY_CONDITIONAL,
    FINDING_TYPE_CONFIRMED,
    Finding,
    make_finding,
    sort_findings,
)
from apisec.history_scanner import HistoricalURL, findings_from_history, get_historical_urls
from apisec.http_client import HttpClientConfig, SafeHttpClient
from apisec.js_analyzer import JSAnalysis, analyze_javascript_urls
from apisec.param_discovery import ParamHint, findings_from_hints
from apisec.profiles import get_profile
from apisec.report_i18n import (
    category_explanation,
    confidence_explanation,
    severity_explanation,
    severity_guide_rows,
    severity_label,
    type_explanation,
)
from apisec.response_diff import ResponseDiffResult, probe_response_differences
from apisec.rigor import rigorous_notes, split_findings_for_rigor
from apisec.scope import ScopePolicy
from apisec.sqli import SqlInjectionProbeResult, probe_sql_injection
from apisec.webscan import ScanResult, expand_checks, normalize_target, run_web_scan


@dataclass
class ParameterProbeResult:
    """Result from low-noise parameter reflection probes."""

    tested: int = 0
    reflected: list[dict[str, str]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class AuditResult:
    """Complete provider-free web audit result."""

    target: str
    final_url: Optional[str]
    checked_at: str
    profile: str
    checks_run: list[str]
    web_scan: ScanResult
    crawl: Optional[CrawlResult]
    javascript: list[JSAnalysis]
    parameter_hints: list[ParamHint]
    parameter_probes: ParameterProbeResult
    response_diffs: ResponseDiffResult
    sqli_probes: SqlInjectionProbeResult
    auto_fuzz: AutoFuzzResult
    api_focus: Optional[ApiFocusAnalysis]
    critical_focus: Optional[CriticalFocusAnalysis]
    fingerprints: list[TechFingerprint]
    historical_urls: list[HistoricalURL]
    nuclei_command: str
    findings: list[Finding]
    notes: list[str] = field(default_factory=list)
    strict_mode: bool = False
    confirmed_only: bool = False
    strict_findings: list[Finding] = field(default_factory=list)
    review_findings: list[Finding] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "final_url": self.final_url,
            "checked_at": self.checked_at,
            "profile": self.profile,
            "checks_run": self.checks_run,
            "web_scan": self.web_scan.to_dict(),
            "crawl": self.crawl.to_dict() if self.crawl else None,
            "javascript": [item.to_dict() for item in self.javascript],
            "parameter_hints": [item.to_dict() for item in self.parameter_hints],
            "parameter_probes": self.parameter_probes.to_dict(),
            "response_diffs": self.response_diffs.to_dict(),
            "sqli_probes": self.sqli_probes.to_dict(),
            "auto_fuzz": self.auto_fuzz.to_dict(),
            "api_focus": self.api_focus.to_dict() if self.api_focus else None,
            "critical_focus": self.critical_focus.to_dict() if self.critical_focus else None,
            "fingerprints": [item.to_dict() for item in self.fingerprints],
            "historical_urls": [item.to_dict() for item in self.historical_urls],
            "nuclei_command": self.nuclei_command,
            "findings": [finding.to_dict() for finding in self.findings],
            "strict_mode": self.strict_mode,
            "confirmed_only": self.confirmed_only,
            "strict_findings": [finding.to_dict() for finding in self.strict_findings],
            "review_findings": [finding.to_dict() for finding in self.review_findings],
            "notes": self.notes,
            "summary": summary_for_findings(self.findings),
            "strict_summary": summary_for_findings(self.strict_findings),
            "review_summary": summary_for_findings(self.review_findings),
        }


async def run_web_audit(
    target: str,
    checks: Optional[Iterable[str]] = None,
    *,
    timeout: float = 10.0,
    profile_name: str = "low-noise",
    scope: ScopePolicy,
    max_depth: int = 2,
    max_urls: int = 80,
    respect_robots_txt: bool = True,
    analyze_js: bool = True,
    probe_params: bool = True,
    response_diff: bool = False,
    probe_sqli: bool = True,
    auto_fuzz: bool = True,
    max_auto_fuzz_probes: int = 30,
    api_focus: bool = True,
    critical_focus: bool = True,
    max_critical_probes: int = 20,
    fingerprint: bool = True,
    include_history: bool = False,
    api_mode: bool = False,
    max_js_files: int = 30,
    max_param_tests: int = 30,
    max_history_urls: int = 100,
    rigorous: bool = False,
    confirmed_only: bool = False,
) -> AuditResult:
    """Run a provider-free authorized audit with web scan, crawl, JS analysis, and safe probes."""
    profile = get_profile(profile_name)
    checks_run = expand_checks(checks or profile.web_checks)
    web_checks = [check for check in checks_run if not (check == "sqli" and probe_sqli)]
    web_result = run_web_scan(
        target,
        web_checks,
        timeout=timeout,
        profile_name=profile_name,
        scope=scope,
    )
    start_url = web_result.final_url or normalize_target(target)[0]
    notes = list(web_result.notes)
    findings: list[Finding] = list(web_result.findings)
    crawl_result: Optional[CrawlResult] = None
    js_results: list[JSAnalysis] = []
    parameter_hints: list[ParamHint] = []
    param_result = ParameterProbeResult()
    response_diff_result = ResponseDiffResult()
    sqli_result = SqlInjectionProbeResult()
    auto_fuzz_result = AutoFuzzResult()
    api_focus_result: Optional[ApiFocusAnalysis] = None
    critical_focus_result: Optional[CriticalFocusAnalysis] = None
    fingerprints: list[TechFingerprint] = []
    historical_urls: list[HistoricalURL] = []

    client = SafeHttpClient(
        HttpClientConfig(
            timeout=timeout,
            max_redirects=5,
            rate_limit=profile.rate_limit,
            scope=scope,
            budget_key="web_scan",
        ),
        user_agent="apisec-audit/0.2 (authorized low-noise testing)",
    )

    start_response = None
    if fingerprint:
        try:
            start_http_result = await asyncio.to_thread(client.request, "GET", start_url)
            start_response = start_http_result.response
        except Exception as exc:
            notes.append(f"Fingerprint fetch failed: {exc.__class__.__name__}: {exc}")

    try:
        crawler = LightCrawler(
            client,
            scope,
            max_depth=max_depth,
            max_urls=max_urls,
            respect_robots_txt=respect_robots_txt,
        )
        crawl_result = await crawler.crawl(start_url)
    except Exception as exc:
        notes.append(f"Crawl failed: {exc.__class__.__name__}: {exc}")

    if crawl_result:
        parameter_hints.extend(crawl_result.parameter_hints)
        findings.extend(findings_from_hints(crawl_result.parameter_hints))

    if crawl_result and analyze_js:
        try:
            js_results, js_findings = await analyze_javascript_urls(
                client,
                crawl_result.js_files,
                base_url=start_url,
                max_files=max_js_files,
            )
            findings.extend(js_findings)
            for js_result in js_results:
                parameter_hints.extend(js_result.parameter_hints)
        except Exception as exc:
            notes.append(f"JavaScript analysis failed: {exc.__class__.__name__}: {exc}")

    if fingerprint:
        try:
            headers = dict(start_response.headers) if start_response is not None else {}
            body = start_response.text if start_response is not None else ""
            js_urls = crawl_result.js_files if crawl_result else []
            fingerprints = detect_technologies(headers, body, js_urls)
            findings.extend(findings_from_fingerprints(fingerprints))
        except Exception as exc:
            notes.append(f"Technology fingerprinting failed: {exc.__class__.__name__}: {exc}")

    if include_history:
        try:
            historical_urls, history_notes = await get_historical_urls(
                start_url,
                limit=max_history_urls,
                timeout=timeout,
            )
            notes.extend(history_notes)
            findings.extend(findings_from_history(historical_urls))
        except Exception as exc:
            notes.append(f"Historical URL lookup failed: {exc.__class__.__name__}: {exc}")

    if crawl_result and probe_params:
        try:
            param_result, param_findings = await probe_reflected_parameters(
                client,
                crawl_result.query_urls,
                max_tests=max_param_tests,
            )
            findings.extend(param_findings)
        except Exception as exc:
            notes.append(f"Parameter probes failed: {exc.__class__.__name__}: {exc}")

    if crawl_result and response_diff:
        try:
            response_diff_result, response_diff_findings = await probe_response_differences(
                client,
                crawl_result.query_urls,
                max_tests=max_param_tests,
            )
            findings.extend(response_diff_findings)
        except Exception as exc:
            notes.append(f"Response diff probes failed: {exc.__class__.__name__}: {exc}")

    if crawl_result and probe_sqli:
        try:
            sqli_result, sqli_findings = await asyncio.to_thread(
                probe_sql_injection,
                client,
                crawl_result.query_urls,
                max_tests=max_param_tests,
            )
            findings.extend(sqli_findings)
        except Exception as exc:
            notes.append(f"SQL injection probes failed: {exc.__class__.__name__}: {exc}")

    if api_focus:
        try:
            api_urls = _api_focus_urls(start_url, crawl_result, js_results, historical_urls)
            api_focus_result = analyze_api_focus(start_url, api_urls)
            findings.extend(api_focus_result.findings)
        except Exception as exc:
            notes.append(f"API focus analysis failed: {exc.__class__.__name__}: {exc}")

    if critical_focus:
        try:
            critical_urls = _api_focus_urls(start_url, crawl_result, js_results, historical_urls)
            critical_focus_result = analyze_critical_focus(
                start_url,
                critical_urls,
                api_focus=api_focus_result,
            )
            observations, critical_probe_findings, executed, critical_errors = await asyncio.to_thread(
                run_critical_focus_probes,
                client,
                critical_focus_result,
                max_probes=max_critical_probes,
            )
            critical_focus_result = attach_probe_results(
                critical_focus_result,
                observations,
                critical_probe_findings,
                executed,
                critical_errors,
            )
            findings.extend(critical_focus_result.findings)
            notes.append(
                f"Critical focus reviewed {len(critical_focus_result.candidates)} candidate(s) "
                f"and executed {critical_focus_result.executed_probes} safe anonymous GET probe(s)."
            )
        except Exception as exc:
            notes.append(f"Critical focus analysis failed: {exc.__class__.__name__}: {exc}")

    if auto_fuzz:
        if _has_confirmed_vulnerability(findings):
            auto_fuzz_result.reason = "Skipped because a confirmed vulnerability was already found."
        else:
            try:
                fuzz_urls = _api_focus_urls(start_url, crawl_result, js_results, historical_urls)
                auto_fuzz_result, auto_fuzz_findings = await asyncio.to_thread(
                    run_auto_fuzz_fallback,
                    client,
                    start_url,
                    fuzz_urls,
                    max_probes=max_auto_fuzz_probes,
                )
                findings.extend(auto_fuzz_findings)
                notes.append(
                    f"Auto fuzz fallback executed {auto_fuzz_result.executed} "
                    f"of {auto_fuzz_result.planned} planned safe GET probes."
                )
            except Exception as exc:
                notes.append(f"Auto fuzz fallback failed: {exc.__class__.__name__}: {exc}")

    if api_mode:
        notes.append("API mode enabled: prioritize JavaScript-discovered /api, /graphql, and /gql endpoints for manual review.")

    all_findings = sort_findings(findings)
    strict_findings: list[Finding] = []
    review_findings: list[Finding] = []
    reported_findings = all_findings
    if rigorous:
        split = split_findings_for_rigor(all_findings, confirmed_only=confirmed_only)
        reported_findings = split.reported
        strict_findings = split.strict
        review_findings = split.review
        notes.extend(rigorous_notes(confirmed_only=confirmed_only))

    return AuditResult(
        target=target,
        final_url=start_url,
        checked_at=datetime.now(timezone.utc).isoformat(),
        profile=profile_name,
        checks_run=checks_run,
        web_scan=web_result,
        crawl=crawl_result,
        javascript=js_results,
        parameter_hints=_dedupe_parameter_hints(parameter_hints),
        parameter_probes=param_result,
        response_diffs=response_diff_result,
        sqli_probes=sqli_result,
        auto_fuzz=auto_fuzz_result,
        api_focus=api_focus_result,
        critical_focus=critical_focus_result,
        fingerprints=fingerprints,
        historical_urls=historical_urls,
        nuclei_command=nuclei_command_for(start_url),
        findings=reported_findings,
        notes=notes,
        strict_mode=rigorous,
        confirmed_only=confirmed_only,
        strict_findings=strict_findings,
        review_findings=review_findings,
    )


async def probe_reflected_parameters(
    client: SafeHttpClient,
    urls: list[str],
    *,
    max_tests: int = 30,
) -> tuple[ParameterProbeResult, list[Finding]]:
    """Probe query parameters with a benign canary and report reflected values."""
    result = ParameterProbeResult()
    findings: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    for url in urls:
        parsed = urlparse(url)
        params = parse_qs(parsed.query, keep_blank_values=True)
        for param in sorted(params):
            if result.tested >= max_tests:
                return result, findings
            key = (parsed.netloc + parsed.path, param)
            if key in seen:
                continue
            seen.add(key)
            canary = f"apisec_reflect_{uuid.uuid4().hex[:10]}"
            test_params = dict(params)
            test_params[param] = [canary]
            test_url = urlunparse(parsed._replace(query=urlencode(test_params, doseq=True)))
            result.tested += 1
            try:
                http_result = await asyncio.to_thread(client.request, "GET", test_url)
            except Exception as exc:
                result.errors.append(f"{url} {param}: {exc.__class__.__name__}: {exc}")
                continue
            response = http_result.response
            if response is None:
                result.errors.append(f"{url} {param}: {http_result.error or 'no response'}")
                continue
            if canary not in response.text[:500_000]:
                continue
            evidence = {
                "url": test_url,
                "param": param,
                "status_code": str(response.status_code),
            }
            result.reflected.append(evidence)
            findings.append(make_finding(
                check="parameters",
                severity="low",
                title="Query parameter value is reflected in response",
                evidence=f"{param} reflected at {test_url}",
                recommendation="Review output encoding and context before attempting any XSS proof of concept.",
                category=CATEGORY_CHAINING,
                confidence=CONFIDENCE_MEDIUM,
                confidence_score=0.55,
                exploitability=EXPLOITABILITY_CONDITIONAL,
                cwe=["CWE-79"],
                false_positive_notes="Reflection alone is not XSS; confirm context and encoding manually.",
                metadata=evidence,
                curl_command=generate_curl_command("GET", test_url),
            ))
    return result, findings


def write_audit_reports(
    result: AuditResult,
    *,
    json_path: str,
    md_path: str,
    html_path: Optional[str] = None,
) -> tuple[str, str, Optional[str]]:
    """Write audit reports in JSON, Markdown, and optionally HTML."""
    with open(json_path, "w") as f:
        json.dump(result.to_dict(), f, indent=2, ensure_ascii=False)
        f.write("\n")
    _chmod_private(json_path)

    with open(md_path, "w") as f:
        f.write(render_audit_markdown(result))
    _chmod_private(md_path)

    if html_path:
        with open(html_path, "w") as f:
            f.write(render_audit_html(result))
        _chmod_private(html_path)
    return json_path, md_path, html_path


def render_audit_markdown(result: AuditResult) -> str:
    """Render a provider-free audit report as Markdown."""
    summary = summary_for_findings(result.findings)
    lines = [
        "# apisec - Authorized Web Audit",
        "",
        f"- **Target**: `{result.target}`",
        f"- **Final URL**: `{result.final_url}`",
        f"- **Checked at**: `{result.checked_at}`",
        f"- **Profile**: `{result.profile}`",
        f"- **Checks run**: `{', '.join(result.checks_run)}`",
        "",
        "## Summary",
        "",
        f"- Total findings: {summary['total_findings']}",
        f"- URLs crawled: {len(result.crawl.urls) if result.crawl else 0}",
        f"- Forms found: {len(result.crawl.forms) if result.crawl else 0}",
        f"- JavaScript files analyzed: {len(result.javascript)}",
        f"- Parameter hints: {len(result.parameter_hints)}",
        f"- Parameter probes: {result.parameter_probes.tested}",
        f"- Response diff probes: {result.response_diffs.tested}",
        f"- SQLi probes: {result.sqli_probes.tested}",
        f"- Auto fuzz probes: {result.auto_fuzz.executed}",
        f"- API focus endpoints: {result.api_focus.to_dict()['endpoint_count'] if result.api_focus else 0}",
        f"- Critical focus candidates: {len(result.critical_focus.candidates) if result.critical_focus else 0}",
        f"- Technologies detected: {len(result.fingerprints)}",
        f"- Historical URLs: {len(result.historical_urls)}",
        "",
    ]
    if result.strict_mode:
        lines.extend([
            f"- Rigorous mode: enabled",
            f"- Strict findings: {len(result.strict_findings)}",
            f"- Review queue: {len(result.review_findings)}",
            "",
        ])
    if summary["severity_counts"]:
        lines.extend(["| Severity | Count |", "|---|---:|"])
        for severity, count in summary["severity_counts"].items():
            lines.append(f"| **{severity.upper()}** | {count} |")
        lines.append("")
    if summary["type_counts"]:
        lines.extend(["| Type | Count |", "|---|---:|"])
        for finding_type, count in sorted(summary["type_counts"].items()):
            lines.append(f"| **{finding_type}** | {count} |")
        lines.append("")
    if result.notes:
        lines.extend(["## Notes", ""])
        for note in result.notes:
            lines.append(f"- {note}")
        lines.append("")
    if result.crawl:
        lines.extend(["## Crawl Inventory", ""])
        for url in result.crawl.urls[:100]:
            lines.append(f"- `{url}`")
        if len(result.crawl.urls) > 100:
            lines.append(f"- ... {len(result.crawl.urls) - 100} more")
        lines.append("")
        if result.crawl.forms:
            lines.extend(["## Forms", ""])
            for form in result.crawl.forms[:50]:
                fields = ", ".join(item.name for item in form.inputs)
                lines.append(f"- `{form.method} {form.action}` from `{form.page_url}` fields: {fields}")
            lines.append("")
    if result.javascript:
        lines.extend(["## JavaScript Inventory", ""])
        for item in result.javascript:
            lines.append(
                f"- `{item.url}` status={item.status_code} endpoints={len(item.endpoints)} "
                f"secrets={len(item.secrets)} flows={len(item.flows)} "
                f"patterns={len(item.dangerous_patterns)}"
            )
        lines.append("")
    if result.fingerprints:
        lines.extend(["## Technology Fingerprints", ""])
        for fp in result.fingerprints:
            version = f" {fp.version}" if fp.version else ""
            lines.append(f"- `{fp.name}{version}` via {fp.source}: {fp.evidence}")
        lines.append("")
    if result.historical_urls:
        lines.extend(["## Historical URLs", ""])
        for item in result.historical_urls[:100]:
            marker = " interesting" if item.interesting else ""
            lines.append(f"- `{item.url}` status={item.status_code} type={item.mime_type}{marker}")
        if len(result.historical_urls) > 100:
            lines.append(f"- ... {len(result.historical_urls) - 100} more")
        lines.append("")
    if result.parameter_hints:
        lines.extend(["## Parameter Hints", ""])
        for hint in result.parameter_hints[:100]:
            lines.append(
                f"- `{hint.name}` ({hint.category}) from {hint.context} at `{hint.source}`"
            )
        if len(result.parameter_hints) > 100:
            lines.append(f"- ... {len(result.parameter_hints) - 100} more")
        lines.append("")
    if result.api_focus:
        api_data = result.api_focus.to_dict()
        lines.extend(["## API Focus", ""])
        if api_data["category_counts"]:
            lines.extend(["| Category | Endpoints |", "|---|---:|"])
            for category, count in api_data["category_counts"].items():
                lines.append(f"| `{category}` | {count} |")
            lines.append("")
        if api_data["safe_probe_plan"]:
            lines.extend(["### Safe API Probe Plan", ""])
            for probe in api_data["safe_probe_plan"][:60]:
                lines.append(
                    f"- **{probe['category']}** `{probe['method']} {probe['url']}`: {probe['purpose']}"
                )
            if len(api_data["safe_probe_plan"]) > 60:
                lines.append(f"- ... {len(api_data['safe_probe_plan']) - 60} more API probes in JSON")
            lines.append("")
    if result.critical_focus:
        critical_data = result.critical_focus.to_dict()
        lines.extend(["## Critical Focus", ""])
        if critical_data["scenario_counts"]:
            lines.extend(["| Scenario | Candidates |", "|---|---:|"])
            for scenario, count in critical_data["scenario_counts"].items():
                lines.append(f"| `{scenario}` | {count} |")
            lines.append("")
        lines.append(f"- Safe anonymous GET probes executed: {critical_data['executed_probes']}")
        lines.append(f"- Exposure observations: {len(critical_data['observations'])}")
        lines.append("")
        if critical_data["observations"]:
            lines.extend(["### Exposure Signals", ""])
            for item in critical_data["observations"][:60]:
                lines.append(
                    f"- **{item['scenario']}** `{item['method']} {item['url']}`: {item['evidence']}"
                )
            lines.append("")
        if critical_data["safe_probe_plan"]:
            lines.extend(["### Critical Manual Probe Plan", ""])
            for probe in critical_data["safe_probe_plan"][:80]:
                lines.append(
                    f"- **{probe['scenario']}** `{probe['method']} {probe['url']}`: {probe['purpose']}"
                )
            if len(critical_data["safe_probe_plan"]) > 80:
                lines.append(f"- ... {len(critical_data['safe_probe_plan']) - 80} more critical probes in JSON")
            lines.append("")
    if result.auto_fuzz.executed or result.auto_fuzz.observations:
        lines.extend(["## Auto Fuzz Fallback", ""])
        lines.append(f"- Planned probes: {result.auto_fuzz.planned}")
        lines.append(f"- Executed probes: {result.auto_fuzz.executed}")
        lines.append(f"- Observations: {len(result.auto_fuzz.observations)}")
        if result.auto_fuzz.reason:
            lines.append(f"- Reason: {result.auto_fuzz.reason}")
        lines.append("")
        for item in result.auto_fuzz.observations[:60]:
            lines.append(f"- **{item.kind}** `{item.method} {item.url}`: {item.reason}")
        if len(result.auto_fuzz.observations) > 60:
            lines.append(f"- ... {len(result.auto_fuzz.observations) - 60} more auto-fuzz observations in JSON")
        lines.append("")
    if result.response_diffs.observations:
        lines.extend(["## Response Differences", ""])
        for item in result.response_diffs.observations[:50]:
            lines.append(
                f"- `{item.param}` at `{item.url}` changed {item.reason}; "
                f"similarity={item.similarity:.2f}"
            )
        lines.append("")
    if result.sqli_probes.observations:
        lines.extend(["## SQL Injection Probes", ""])
        for item in result.sqli_probes.observations[:50]:
            lines.append(
                f"- `{item.param}` at `{item.url}` via {item.technique}: {item.evidence}"
            )
        lines.append("")
    if result.nuclei_command:
        lines.extend([
            "## Optional Nuclei Follow-Up",
            "",
            "Run only if the program permits template-based scanning:",
            "",
            "```bash",
            result.nuclei_command,
            "```",
            "",
        ])
    if result.findings:
        heading = "## Strict Findings" if result.strict_mode and result.confirmed_only else "## Findings"
        lines.extend([heading, ""])
        for finding in result.findings:
            lines.extend([
                f"### {finding.severity.upper()} - {finding.title}",
                "",
                f"- **Check**: {finding.check}",
                f"- **Type**: {finding.finding_type}",
                f"- **Category**: {finding.category}",
                f"- **Confidence**: {finding.confidence} ({finding.confidence_score:.2f})",
                f"- **Exploitability**: {finding.exploitability}",
                f"- **Evidence**: {finding.evidence}",
                f"- **Recommendation**: {finding.recommendation}",
                "",
            ])
            if finding.curl_command:
                lines.extend([
                    "- **Reproduce manually**:",
                    "",
                    "  ```bash",
                    "  " + finding.curl_command.replace("\n", "\n  "),
                    "  ```",
                    "",
                ])
            if finding.false_positive_notes:
                lines.extend([f"- **False-positive notes**: {finding.false_positive_notes}", ""])
    else:
        heading = "## Strict Findings" if result.strict_mode else "## Findings"
        empty = "No high-confidence findings met the rigorous threshold." if result.strict_mode else "No findings from selected checks."
        lines.extend([heading, "", empty, ""])
    if result.strict_mode and result.review_findings:
        lines.extend(["## Review Queue", ""])
        lines.append("These items are not reported as confirmed vulnerabilities in rigorous mode.")
        lines.append("")
        for finding in result.review_findings[:80]:
            lines.extend([
                f"### {finding.severity.upper()} - {finding.title}",
                "",
                f"- **Check**: {finding.check}",
                f"- **Type**: {finding.finding_type}",
                f"- **Confidence**: {finding.confidence} ({finding.confidence_score:.2f})",
                f"- **Evidence**: {finding.evidence}",
                "",
            ])
            if finding.false_positive_notes:
                lines.extend([f"- **Why review only**: {finding.false_positive_notes}", ""])
        if len(result.review_findings) > 80:
            lines.append(f"- ... {len(result.review_findings) - 80} more review items in JSON")
            lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def render_audit_html(result: AuditResult) -> str:
    """Render a provider-free audit report as HTML."""
    summary = summary_for_findings(result.findings)
    severity_rows = "".join(
        f"<tr><td>{html.escape(severity_label(sev))}</td><td>{count}</td>"
        f"<td>{html.escape(severity_explanation(sev))}</td></tr>"
        for sev, count in summary["severity_counts"].items()
    )
    type_rows = "".join(
        f"<tr><td>{html.escape(finding_type)}</td><td>{count}</td></tr>"
        for finding_type, count in sorted(summary["type_counts"].items())
    )
    finding_html = []
    for finding in result.findings:
        curl_html = ""
        if finding.curl_command:
            curl_html = (
                "<dt>Reproduce</dt>"
                f"<dd><code>{html.escape(finding.curl_command)}</code></dd>"
            )
        finding_html.append(f"""
        <section class="finding {html.escape(finding.severity)}">
          <h3>{html.escape(severity_label(finding.severity))} - {html.escape(finding.title)}</h3>
          <dl>
            <dt>Check / Teste</dt><dd>{html.escape(finding.check)}</dd>
            <dt>Type / Tipo</dt><dd>{html.escape(finding.finding_type)}<br><small>{html.escape(type_explanation(finding.finding_type))}</small></dd>
            <dt>Severity / Severidade</dt><dd>{html.escape(severity_explanation(finding.severity))}</dd>
            <dt>Category / Categoria</dt><dd>{html.escape(finding.category)}<br><small>{html.escape(category_explanation(finding.category))}</small></dd>
            <dt>Confidence / Confianca</dt><dd>{html.escape(finding.confidence)} ({finding.confidence_score:.2f})<br><small>{html.escape(confidence_explanation(finding.confidence))}</small></dd>
            <dt>Exploitability / Explorabilidade</dt><dd>{html.escape(finding.exploitability)}</dd>
            <dt>Evidence / Evidencia</dt><dd><code>{html.escape(finding.evidence)}</code></dd>
            <dt>Recommendation / Correcao</dt><dd>{html.escape(finding.recommendation)}</dd>
            {curl_html}
          </dl>
        </section>
        """)
    review_html = []
    if result.strict_mode:
        for finding in result.review_findings[:80]:
            review_html.append(f"""
            <section class="finding review">
              <h3>{html.escape(severity_label(finding.severity))} - {html.escape(finding.title)}</h3>
              <dl>
                <dt>Check / Teste</dt><dd>{html.escape(finding.check)}</dd>
                <dt>Type / Tipo</dt><dd>{html.escape(finding.finding_type)}<br><small>{html.escape(type_explanation(finding.finding_type))}</small></dd>
                <dt>Severity / Severidade</dt><dd>{html.escape(severity_explanation(finding.severity))}</dd>
                <dt>Confidence / Confianca</dt><dd>{html.escape(finding.confidence)} ({finding.confidence_score:.2f})<br><small>{html.escape(confidence_explanation(finding.confidence))}</small></dd>
                <dt>Evidence / Evidencia</dt><dd><code>{html.escape(finding.evidence)}</code></dd>
              </dl>
            </section>
            """)
    notes = "".join(f"<li>{html.escape(note)}</li>" for note in result.notes)
    hint_rows = "".join(
        "<tr>"
        f"<td><code>{html.escape(hint.name)}</code></td>"
        f"<td>{html.escape(hint.category)}</td>"
        f"<td>{html.escape(hint.context)}</td>"
        f"<td><code>{html.escape(hint.source)}</code></td>"
        "</tr>"
        for hint in result.parameter_hints[:100]
    )
    api_rows = ""
    api_probe_rows = ""
    if result.api_focus:
        api_data = result.api_focus.to_dict()
        api_rows = "".join(
            f"<tr><td><code>{html.escape(category)}</code></td><td>{count}</td></tr>"
            for category, count in api_data.get("category_counts", {}).items()
        )
        api_probe_rows = "".join(
            f"<tr><td><code>{html.escape(probe['category'])}</code></td>"
            f"<td>{html.escape(probe['method'])}</td>"
            f"<td><code>{html.escape(probe['url'])}</code></td>"
            f"<td>{html.escape(probe['purpose'])}</td></tr>"
            for probe in (api_data.get("safe_probe_plan") or [])[:60]
        )
    critical_rows = ""
    critical_probe_rows = ""
    critical_observation_rows = ""
    if result.critical_focus:
        critical_data = result.critical_focus.to_dict()
        critical_rows = "".join(
            f"<tr><td><code>{html.escape(scenario)}</code></td><td>{count}</td></tr>"
            for scenario, count in critical_data.get("scenario_counts", {}).items()
        )
        critical_probe_rows = "".join(
            f"<tr><td><code>{html.escape(probe['scenario'])}</code></td>"
            f"<td>{html.escape(probe['method'])}</td>"
            f"<td><code>{html.escape(probe['url'])}</code></td>"
            f"<td>{html.escape(probe['purpose'])}</td></tr>"
            for probe in (critical_data.get("safe_probe_plan") or [])[:80]
        )
        critical_observation_rows = "".join(
            f"<tr><td><code>{html.escape(item['scenario'])}</code></td>"
            f"<td>{html.escape(str(item['status_code']))}</td>"
            f"<td><code>{html.escape(item['url'])}</code></td>"
            f"<td>{html.escape(item['evidence'])}</td></tr>"
            for item in (critical_data.get("observations") or [])[:60]
        )
    fuzz_rows = "".join(
        f"<tr><td>{html.escape(item.kind)}</td><td>{html.escape(item.method)}</td>"
        f"<td><code>{html.escape(item.url)}</code></td><td>{html.escape(item.reason)}</td></tr>"
        for item in result.auto_fuzz.observations[:60]
    )
    findings_heading = "Strict Findings" if result.strict_mode and result.confirmed_only else "Findings"
    empty_findings = (
        "No high-confidence findings met the rigorous threshold."
        if result.strict_mode
        else "No findings from selected checks."
    )
    findings_block = "".join(finding_html) or f"<p>{html.escape(empty_findings)}</p>"
    review_intro = (
        "These items are not reported as confirmed vulnerabilities in rigorous mode."
        if result.strict_mode
        else "Rigorous mode was not enabled."
    )
    review_block = "".join(review_html) or "<p>No review-only items.</p>"
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>apisec Authorized Web Audit</title>
  <style>
    body {{ margin: 28px; color: #17202c; background: #fbfaf7; font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, sans-serif; line-height: 1.45; }}
    header, main {{ max-width: 1120px; }}
    h1 {{ margin: 0 0 8px; font-size: 42px; letter-spacing: 0; }}
    h2 {{ margin-top: 28px; }}
    table {{ border-collapse: collapse; background: white; border: 1px solid #d8dee8; }}
    td, th {{ border-bottom: 1px solid #d8dee8; padding: 9px 12px; text-align: left; }}
    code {{ white-space: pre-wrap; word-break: break-word; }}
    .metrics {{ display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 10px; margin: 18px 0; }}
    .metric, .finding {{ background: white; border: 1px solid #d8dee8; border-radius: 8px; padding: 14px; }}
    .metric strong {{ display: block; font-size: 26px; }}
    .finding {{ border-left: 5px solid #667085; margin: 12px 0; }}
    .high, .critical {{ border-left-color: #b42318; }}
    .medium {{ border-left-color: #a55b15; }}
    .low {{ border-left-color: #225cc8; }}
    .info {{ border-left-color: #0b735f; }}
    dl {{ display: grid; grid-template-columns: 160px minmax(0, 1fr); gap: 6px 12px; }}
    dt {{ font-weight: 700; }}
    dd {{ margin: 0; color: #5d6674; }}
    small {{ color: #5d6674; }}
    @media (max-width: 760px) {{ h1 {{ font-size: 32px; }} .metrics {{ grid-template-columns: 1fr 1fr; }} dl {{ grid-template-columns: 1fr; }} }}
  </style>
</head>
<body>
  <header>
    <h1>apisec Authorized Web Audit / Auditoria Web Autorizada</h1>
    <p><strong>Target:</strong> <code>{html.escape(result.target)}</code></p>
    <p><strong>Final URL:</strong> <code>{html.escape(str(result.final_url))}</code></p>
    <p><strong>Profile:</strong> {html.escape(result.profile)}</p>
  </header>
  <main>
    <section class="metrics">
      <div class="metric"><span>{'Strict findings' if result.strict_mode else 'Findings'}</span><strong>{summary['total_findings']}</strong></div>
      <div class="metric"><span>URLs</span><strong>{len(result.crawl.urls) if result.crawl else 0}</strong></div>
      <div class="metric"><span>Forms</span><strong>{len(result.crawl.forms) if result.crawl else 0}</strong></div>
      <div class="metric"><span>{'Review queue' if result.strict_mode else 'SQLi'}</span><strong>{len(result.review_findings) if result.strict_mode else result.sqli_probes.tested}</strong></div>
    </section>
    <section>
      <h2>Severity / Severidade</h2>
      <table><tbody>{severity_rows or '<tr><td>No findings</td><td>0</td></tr>'}</tbody></table>
    </section>
    <section>
      <h2>How to read severity / Como ler a severidade</h2>
      <table><tbody>{severity_guide_rows()}</tbody></table>
    </section>
    <section>
      <h2>Finding Types / Tipos de achado</h2>
      <table><tbody>{type_rows or '<tr><td>No findings</td><td>0</td></tr>'}</tbody></table>
    </section>
    <section>
      <h2>Parameter Hints / Pistas de parametros</h2>
      <table>
        <thead><tr><th>Name</th><th>Category</th><th>Context</th><th>Source</th></tr></thead>
        <tbody>{hint_rows or '<tr><td colspan="4">No parameter hints.</td></tr>'}</tbody>
      </table>
    </section>
    <section>
      <h2>API Focus / Foco em APIs reais</h2>
      <table>
        <thead><tr><th>Category</th><th>Endpoints</th></tr></thead>
        <tbody>{api_rows or '<tr><td colspan="2">No API focus categories.</td></tr>'}</tbody>
      </table>
      <h3>Safe API Probe Plan</h3>
      <table>
        <thead><tr><th>Category</th><th>Method</th><th>URL</th><th>Purpose</th></tr></thead>
        <tbody>{api_probe_rows or '<tr><td colspan="4">No API probes planned.</td></tr>'}</tbody>
      </table>
    </section>
    <section>
      <h2>Critical Focus / Foco critico</h2>
      <table>
        <thead><tr><th>Scenario</th><th>Candidates</th></tr></thead>
        <tbody>{critical_rows or '<tr><td colspan="2">No critical-focus candidates.</td></tr>'}</tbody>
      </table>
      <h3>Anonymous Exposure Signals</h3>
      <table>
        <thead><tr><th>Scenario</th><th>Status</th><th>URL</th><th>Evidence</th></tr></thead>
        <tbody>{critical_observation_rows or '<tr><td colspan="4">No anonymous exposure signals.</td></tr>'}</tbody>
      </table>
      <h3>Critical Manual Probe Plan</h3>
      <table>
        <thead><tr><th>Scenario</th><th>Method</th><th>URL</th><th>Purpose</th></tr></thead>
        <tbody>{critical_probe_rows or '<tr><td colspan="4">No critical probes planned.</td></tr>'}</tbody>
      </table>
    </section>
    <section>
      <h2>Auto Fuzz Fallback / Fuzz automatico</h2>
      <p>Planned: {result.auto_fuzz.planned} | Executed: {result.auto_fuzz.executed} | Observations: {len(result.auto_fuzz.observations)}</p>
      <table>
        <thead><tr><th>Kind</th><th>Method</th><th>URL</th><th>Reason</th></tr></thead>
        <tbody>{fuzz_rows or '<tr><td colspan="4">No auto-fuzz observations.</td></tr>'}</tbody>
      </table>
    </section>
    <section>
      <h2>Optional Nuclei Follow-Up / Proximo passo opcional com nuclei</h2>
      <p><code>{html.escape(result.nuclei_command)}</code></p>
    </section>
    <section>
      <h2>Notes / Notas</h2>
      <ul>{notes or '<li>No notes.</li>'}</ul>
    </section>
    <section>
      <h2>{html.escape(findings_heading)} / Achados</h2>
      {findings_block}
    </section>
    <section>
      <h2>Review Queue / Fila de revisao</h2>
      <p>{html.escape(review_intro)}</p>
      {review_block}
    </section>
  </main>
</body>
</html>
"""


def summary_for_findings(findings: list[Finding]) -> dict:
    """Return severity counts for a finding collection."""
    counts: dict[str, int] = {}
    type_counts: dict[str, int] = {}
    for finding in findings:
        counts[finding.severity] = counts.get(finding.severity, 0) + 1
        type_counts[finding.finding_type] = type_counts.get(finding.finding_type, 0) + 1
    ordered = {
        severity: counts[severity]
        for severity in ("critical", "high", "medium", "low", "info")
        if severity in counts
    }
    return {
        "total_findings": len(findings),
        "severity_counts": ordered,
        "type_counts": type_counts,
    }


def nuclei_command_for(url: str) -> str:
    """Return a suggested optional nuclei command without executing it."""
    return f"nuclei -u {url} -t cves/ -t exposures/ -stats"


def _api_focus_urls(
    start_url: str,
    crawl_result: Optional[CrawlResult],
    js_results: list[JSAnalysis],
    historical_urls: list[HistoricalURL],
) -> list[str]:
    urls = [start_url]
    if crawl_result:
        urls.extend(crawl_result.urls)
        urls.extend(crawl_result.query_urls)
    for item in js_results:
        urls.extend(item.endpoints)
    urls.extend(item.url for item in historical_urls)
    seen: set[str] = set()
    out: list[str] = []
    for url in urls:
        if not url or url in seen:
            continue
        seen.add(url)
        out.append(url)
    return out


def _has_confirmed_vulnerability(findings: list[Finding]) -> bool:
    for finding in findings:
        if finding.finding_type == FINDING_TYPE_CONFIRMED:
            return True
        if (
            finding.category == CATEGORY_EXPLOITABLE
            and finding.severity in {"critical", "high", "medium"}
            and finding.confidence_score >= 0.8
        ):
            return True
    return False


def _dedupe_parameter_hints(hints: list[ParamHint]) -> list[ParamHint]:
    seen: set[tuple[str, str, str]] = set()
    out: list[ParamHint] = []
    for hint in hints:
        key = (hint.name, hint.category, hint.source)
        if key in seen:
            continue
        seen.add(key)
        out.append(hint)
    return out


def _chmod_private(path: str) -> None:
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass

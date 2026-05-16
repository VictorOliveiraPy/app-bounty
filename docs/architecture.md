# Architecture

`apisec` is split into small layers so checks stay explainable and low-noise.

## CLI

`apisec/cli.py` owns command parsing and user prompts. It delegates work to
scanner, runner, provider, and report modules.

## Safety Layer

`apisec/scope.py`, `apisec/safety.py`, and `apisec/http_client.py` enforce
operational controls: explicit authorization scope, per-run request budgets,
bounded retries, timeout defaults, rate delay and jitter, stop on 429,
captcha/challenge detection, 5xx stopping, and WAF/CDN observation.

## Finding Model

`apisec/findings.py` provides the shared typed dataclass used by both web and
API reports. It includes category, severity, confidence, exploitability, CWE,
OWASP, Bugcrowd VRT, remediation, reproducibility, and false-positive context.

## Web Scanner

`apisec/webscan.py` implements a conservative web review: homepage request,
bounded redirects, header/cookie/TLS inspection, one CORS probe, one OPTIONS
probe, and JSON/Markdown/HTML reporting.

## Passive OpenAPI Import

`apisec/openapi.py` parses local OpenAPI/Swagger documents without network
traffic or remote reference resolution. It produces an endpoint inventory and
review checklist for authorization, mass assignment, admin/internal exposure,
documented auth failures, and rate-limit documentation.

`apisec/api_security.py` builds on that inventory for a passive API security
review. It emits structured findings and safe manual probe suggestions for
GraphQL, BOLA/IDOR candidates, mass assignment, content-type switching, method
override, rate-limit bypass headers, API version exposure, admin/internal
routes, and offline JWT hygiene. The module does not execute probes.

## Advanced Modules

The 2026 bug bounty helpers are implemented as safe, modular planning and
analysis layers:

- `apisec/oob_detection.py` builds OOB canary payload plans and analyzes
  callback logs without sending payloads or polling services automatically.
- `apisec/idor_access_control.py` detects predictable object IDs, creates
  multi-session IDOR/BOLA review plans, and compares captured responses.
- `apisec/browser_automation.py` creates Playwright-oriented crawl plans, can
  run an optional same-origin Playwright crawl when the dependency is installed,
  and statically reviews DOM snapshots for dangerous event handlers, Shadow
  DOM, and WebSocket construction.
- `apisec/recon.py` generates passive recon candidates, CT-log parsing helpers,
  optional crt.sh lookup, exposed-file classifiers, opt-in light TCP port
  checks, and light port-review plans.
- `apisec/smart_fuzzing.py` creates bounded GET-only parameter, path, and
  header probe plans plus reflection detection helpers.
- `apisec/auto_fuzz.py` executes the safe GET-only fuzz fallback when an audit
  has not found a confirmed vulnerability, then emits review-lead findings.
- `apisec/critical_focus.py` prioritizes critical-impact bug classes such as
  auth bypass, arbitrary interaction/log retrieval, AI interaction logs,
  DAST/executor/RCE surfaces, and critical SQLi candidates with GET-only
  exposure probes.
- `apisec/vuln_chaining.py` correlates findings into possible impact chains and
  provides conservative CVSS-like scoring.
- `apisec/pro_report.py` exports Bugcrowd/HackerOne-style drafts, Jira JSON,
  GitHub issue Markdown, and an interactive HTML dashboard.
- `apisec/compliance.py` handles JSONL request logging, safe-harbor checks,
  request budgets, and adaptive rate state for 403/429 responses.
- `apisec/heuristics.py` deduplicates findings, validates context, detects
  response anomalies, scores priority, and stores false-positive feedback.
- `apisec/advanced_plan.py` ties the modules together behind
  `apisec advanced plan`.

## API/BAC Runner

`apisec/runner.py` resolves account IDs, token files, path/body templates, and
plugin specs into dry-run curl commands or live requests. It supports REST and
GraphQL request bodies and runs reusable assertions after live responses.

## Plugins

`apisec/plugins/base.py` defines `TestSpec`. A plugin is a Python module with a
module-level `SPEC`. `apisec/plugins/registry.py` reports import errors without
hiding the rest of the plugin set.

## Providers

Providers know how to authenticate request headers, ping the target API, and
discover IDs for accounts controlled by the tester. Provider class discovery is
implemented in `apisec/providers/registry.py`.

## Reporting

`apisec/reporting.py` renders API/BAC JSONL logs into Markdown, enriched JSON,
and HTML. Web reports are rendered directly by `apisec/webscan.py`.
`apisec/bundles.py` creates private report bundles with manifests, hashes,
scope/config snapshots, and redacted JSONL evidence.
`apisec/baseline.py` compares local JSON artifacts from web scans, API reports,
and OpenAPI inventories to identify added, resolved, evidence-changed, and
severity-changed items for retest and CI workflows.

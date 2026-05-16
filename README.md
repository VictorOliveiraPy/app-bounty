# apisec

`apisec` is a low-noise AppSec/API Security toolkit for authorized testing,
manual triage, bug bounty research, and internal security reviews.

It is intentionally manual-first: the framework helps prepare precise requests,
classify observations, preserve evidence, and generate reports. It does not
fuzz aggressively, brute-force, crawl broadly, bypass captchas, or run
destructive actions unless a plugin explicitly marks the action and you confirm
it.

## Core Principles

- Authorized testing only.
- Dry-run by default for API/BAC plugins.
- Low request volume with rate limits and jitter.
- Stop on 429, captcha/challenge markers, and repeated 5xx responses.
- Treat WAF/CDN detection as operational context, not a vulnerability.
- Prefer evidence quality and reproducibility over scanner volume.
- Classify findings conservatively to reduce false positives.

## Install

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
```

## Generic Web Review

Edit `scope.yaml` first. `apisec` refuses to send traffic to hosts that are not
declared in `allowed_hosts`, and enforces the per-run `request_budget`.

```bash
python -m apisec scan
python -m apisec scan https://www.etsy.com --profile low-noise --yes
python -m apisec scan localhost:3000 --check headers --check content --yes
python -m apisec scan https://www.etsy.com --yes --bundle-dir report_bundles
```

Outputs:

- `web_scan_results.json`
- `web_report.md`
- `web_report.html`

Checks include CSP quality, HSTS strength, CORS, cookies, clickjacking,
passive HTML content review, cache-control, dangerous methods, debug headers,
TLS certificate posture, redirect safety, low-noise SQL injection checks for
GET query parameters, and WAF/CDN context.

## Provider-Free Web Audit

For a fuller authorized review without configuring a provider:

```bash
python -m apisec audit https://example.com --yes --request-budget 120
python -m apisec audit https://example.com --yes --deep --format bugcrowd
python -m apisec audit https://example.com --yes --rigorous --format bugcrowd
python -m apisec audit https://example.com --yes --api-mode
python -m apisec audit https://example.com --yes --rigorous --api-mode --format bugcrowd
```

This runs the normal low-noise web scan, then adds:

- bounded same-scope crawler;
- passive form inventory;
- JavaScript download and endpoint/secret-pattern review;
- lightweight JavaScript source-to-sink flow analysis for DOM XSS and client-side injection;
- passive parameter discovery from HTML/JS hints;
- benign query-parameter reflection probes;
- low-noise SQL injection probes for GET query parameters (error signatures and boolean response differences);
- API-focus classification for real discovered endpoints: authenticated routes, JWT/OAuth, IDOR/BOLA, password reset, upload, race-condition, privilege-escalation, and business-logic review;
- critical-impact focus for auth bypass, arbitrary interaction/log retrieval, AI interaction log exposure, DAST/executor/RCE surfaces, and critical SQLi candidates;
- automatic safe fuzz fallback when no confirmed vulnerability is found (`--max-auto-fuzz-probes`, default 30);
- optional response-difference probes with harmless parameter value changes;
- optional Wayback Machine historical URL inventory;
- passive framework/technology fingerprinting;
- observation/vulnerability/information labels;
- cURL reproduction commands where a finding has a concrete request;
- optional Bugcrowd/HackerOne Markdown drafts;
- optional local audit plugins via `--plugin`;
- optional nuclei follow-up command in the report;
- rigorous mode with strict high-confidence findings plus a separate review queue;
- JSON, Markdown, and HTML audit reports.

The audit does not brute-force directories, exploit XSS/SQLi, bypass WAFs, or
submit forms. Reflection, critical-focus, and auto-fuzz findings are review
leads unless a report includes direct exposure evidence. Critical-focus active
checks are anonymous GET-only exposure probes; DAST/executor/RCE surfaces and
state-changing routes are planned for manual validation instead of being
triggered automatically. The auto-fuzz fallback is GET-only, scoped, budgeted,
and can be disabled with `--no-auto-fuzz`.

JavaScript flow findings are only emitted when a controllable source reaches a
risky sink. Isolated names such as `id`, `path`, `url`, `test`, and `debug`,
or sinks with no identified source, remain inventory context instead of
findings.

`--rigorous` is slower and raises the default crawl, JavaScript, Wayback, and
parameter-review limits. In this mode the primary `findings` list contains only
strict high-confidence issues with direct evidence; weaker signals remain in
`review_findings` for manual triage.

You can compare a new audit against a previous artifact:

```bash
python -m apisec audit https://example.com --yes --diff previous_audit_results.json
```

The diff reports added, resolved, evidence-changed, and severity-changed items,
including new crawled URLs, JavaScript endpoints, parameter hints,
fingerprints, historical URLs, and response-difference observations.

Custom provider-free checks can be loaded with:

```bash
python -m apisec audit https://example.com --yes --plugin examples/audit_plugin_skeleton.py
```

## Provider-Free Bug Bounty GUI

For day-to-day web reviews where you only need to enter the target and bug
bounty program, open the local UI:

```bash
python -m apisec gui
```

The browser screen asks for:

- bug bounty program name/URL;
- target or base domain;
- authorization confirmation;
- selected web checks;
- optional wildcard/subdomain authorization;
- optional manual subdomain list.

The GUI creates a temporary authorized scope for that run, executes scans in a
background thread, can run the expanded crawler/JS/parameter audit, and writes
complete campaign artifacts under `gui_runs/`:

- `campaign_results.json`
- `campaign_report.md`
- `campaign_report.html`
- generated scope file
- optional private ZIP bundle

Subdomain discovery is passive through certificate transparency and capped by
the UI limit. Only enable it when the program scope explicitly allows wildcard
or subdomain testing.

## Passive API Review

Import a local OpenAPI/Swagger file to build an endpoint inventory and review
checklist without sending traffic or resolving remote references:

```bash
python -m apisec openapi import openapi.yaml
python -m apisec openapi import openapi.yaml --bundle-dir report_bundles
```

Outputs:

- `openapi_inventory.json`
- `openapi_inventory.md`

The importer flags review areas such as unauthenticated state-changing routes,
object-level authorization candidates, mass-assignment review points,
admin/internal-looking routes, missing `401`/`403` documentation, and missing
`429` documentation. These are triage prompts, not vulnerability claims.

For a deeper passive API security review, run:

```bash
python -m apisec openapi security openapi.yaml
python -m apisec openapi security openapi.yaml --jwt-token "$TOKEN"
```

This adds API-focused findings and safe manual probe suggestions for GraphQL,
BOLA/IDOR candidates, mass assignment, method override headers, client-IP
override/rate-limit bypass headers, content-type switching, old API versions,
admin/internal routes, and offline JWT issues such as `alg=none`, missing
expiration, long lifetime, or weak HMAC secrets. It does not send requests.

## Advanced Safe Plan

To generate one combined plan for the newer professional modules without
running exploit traffic:

```bash
python -m apisec advanced plan https://example.com \
  --yes \
  --scope-domain example.com \
  --openapi-spec openapi.yaml \
  --jwt-token "$TOKEN" \
  --oob-domain your-canary.example.net
```

Outputs:

- `advanced_plan.json`
- `advanced_plan.md`

The plan combines passive API security, API-focus endpoint classification
(authenticated endpoints, JWT/OAuth, IDOR, reset password, business logic,
upload, race-condition, privilege escalation, and SQLi probe candidates), OOB
payload planning, critical-impact review candidates, IDOR/access-control review
candidates, browser automation steps, recon review, bounded non-destructive
fuzzing probes, vulnerability chain analysis, and safe-harbor compliance checks.
It is a planning artifact: disabled OOB/body payloads require explicit
authorization, command-injection entries are review markers without shell
syntax, and active browser/port/screenshot work remains opt-in.

## API/BAC Review

```bash
python -m apisec scope validate
python -m apisec config validate
python -m apisec plugins list
python -m apisec test run --all
python -m apisec report --bundle-dir report_bundles
```

For Etsy reference testing, configure `.env` from `.env.example`, authenticate
both accounts you control, discover IDs, then run a single live plugin:

```bash
python -m apisec auth login --account A
python -m apisec auth login --account B
python -m apisec ids discover
python -m apisec test run BAC-02 --live
```

Destructive plugins require `--i-confirm-destructive` and should only target
resources created specifically for testing.

Any live `POST`, `PUT`, `PATCH`, or `DELETE` also requires
`--i-confirm-state-change`. This protects tests that are state-changing but not
intended to be destructive. `--i-confirm-destructive` implies state-change
confirmation for explicitly destructive plugins.

If a live run observes a safety stop (`429`, configured `5xx`, captcha/challenge
markers, or WAF stop policy), remaining plugins are not executed in that run.

## Baseline Diff

Compare two local JSON artifacts to detect new, resolved, evidence-changed, and
severity-changed items. This works with web scan JSON, API report JSON, and
OpenAPI inventory JSON.

```bash
python -m apisec baseline diff previous_web_scan.json web_scan_results.json
python -m apisec baseline diff previous.json current.json --fail-on-added
python -m apisec baseline diff previous.json current.json --bundle-dir report_bundles
```

Outputs:

- `baseline_diff.json`
- `baseline_diff.md`

## Finding Classification

Reports include category, severity, confidence label, numeric confidence score,
exploitability, CWE, OWASP/API Security mapping, Bugcrowd VRT mapping,
remediation guidance, reproducibility notes, and false-positive notes.

Categories:

- `informational`
- `hardening issue`
- `requires chaining`
- `exploitable vulnerability`

Exploitability:

- `none`
- `theoretical`
- `conditional`
- `practical`

## Scan Profiles

- `passive`: homepage response plus TLS/cookie/header review.
- `low-noise`: default web review with bounded CORS/method probes.
- `auth-review`: conservative profile for authenticated manual testing.
- `api-bac`: strict API/BAC profile, dry-run-first, no state-changing default.

The scanner is intentionally conservative. Missing hardening headers on a
single unauthenticated response are reported as triage context, not as proof of
an exploitable vulnerability.

## Developer Workflow

```bash
make PY=.venv/bin/python check
make PY=.venv/bin/python lint
make PY=.venv/bin/python test
make PY=.venv/bin/python dry
make PY=.venv/bin/python report
make PY=.venv/bin/python report-bundle
make PY=.venv/bin/python openapi-import OPENAPI=openapi.yaml
make PY=.venv/bin/python baseline-diff BASELINE=old.json CURRENT=new.json
```

## Extending

- Providers live in `apisec/providers/`.
- API/BAC plugins live in `apisec/plugins/<provider>/`.
- Web scan checks live in `apisec/webscan.py`.
- Passive OpenAPI import lives in `apisec/openapi.py`.
- Baseline artifact comparison lives in `apisec/baseline.py`.
- Reusable API assertions live in `apisec/assertions.py`.
- Shared finding taxonomy lives in `apisec/findings.py` and `apisec/taxonomy.py`.

See `docs/architecture.md`, `docs/generic_web_scan.md`, `docs/methodology.md`,
and `examples/`.

## Safety Boundary

`apisec` is not a mass scanner. Do not use it against targets you do not own or
do not have explicit permission to test.

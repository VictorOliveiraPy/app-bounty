# Generic Web Scan

`apisec scan` adds an interactive workflow for a normal web target. It asks
for a domain/URL, lets you choose a check, confirms authorization, then writes:

- `web_scan_results.json`
- `web_report.md`
- `web_report.html`

Before scanning, put the exact authorized host in `scope.yaml`. The scanner
refuses out-of-scope hosts and stops when the `web_scan` request budget is
exhausted.

The scanner is intentionally low-noise. It does not fuzz, exploit, brute-force,
or crawl deeply. It checks the homepage response, bounded CORS/OPTIONS probes,
and TLS metadata when HTTPS is available. All active HTTP probes use the safe
HTTP client so rate limiting, jitter, redirects, and stop conditions are shared
with the rest of the framework.

## Interactive use

```bash
python -m apisec scan
```

Prompts:

1. Target domain/URL, e.g. `https://example.com`, `localhost:3000`, or
   `127.0.0.1:3000`
2. Check type:
   - `all`
   - `headers`
   - `cookies`
   - `cors`
   - `tls`
   - `content`
   - `cache`
   - `methods`
   - `debug`
3. Authorization confirmation

## Local GUI

For a provider-free bug bounty workflow:

```bash
python -m apisec gui
```

This opens a local browser UI at `127.0.0.1:8765`. Instead of configuring a
provider, fill in the bug bounty program, target, authorization checkbox, test
types, and optional subdomain settings. Each run creates a temporary scope file
under `gui_runs/`, executes in a background thread, and produces JSON,
Markdown, HTML, and an optional ZIP bundle.

Subdomain discovery uses passive certificate transparency (`crt.sh`) and is
capped by the UI limit. Manual subdomains can also be pasted into the form.
Only enable wildcard/subdomain scanning when the bug bounty program explicitly
allows it.

## Expanded Provider-Free Audit

Use `audit` when you want more than the homepage posture scan:

```bash
python -m apisec audit https://example.com --yes --request-budget 120
python -m apisec audit https://example.com --yes --max-depth 1 --max-urls 25 --no-params
python -m apisec audit https://example.com --yes --deep --format bugcrowd
python -m apisec audit https://example.com --yes --rigorous --format bugcrowd
python -m apisec audit https://example.com --yes --api-mode
```

The audit command keeps the same authorization and scope model, then adds a
bounded crawler, form inventory, JavaScript endpoint/secret-pattern review,
source-to-sink JavaScript flow analysis for DOM XSS/client-side injection,
benign parameter reflection probes, low-noise GET SQLi probes, API-focus
classification, critical-impact focus, and an automatic safe fuzz fallback when
no confirmed vulnerability is found. It also labels report items as
`vulnerability`, `observation`, or `information`, and adds cURL reproduction
commands when a finding has a concrete request. It writes:

- `audit_results.json`
- `audit_report.md`
- `audit_report.html`
- optional `audit_bugcrowd.md`
- optional `audit_hackerone.md`

`--rigorous` favors accuracy over speed. It raises the default crawl, JavaScript,
Wayback, and parameter-review limits, writes only strict high-confidence issues
to the primary `findings` list, and keeps weaker leads in `review_findings`.

Reflection and auto-fuzz probes use harmless canary values and only report
review leads. They do not inject script payloads, submit forms, run SQLi
timing payloads, or brute-force directories. The fallback fuzzing is GET-only,
scoped, and capped by `--max-auto-fuzz-probes` (default 30); use
`--no-auto-fuzz` to disable it.

Critical-focus checks prioritize classes seen in high-value reports: auth
bypass, arbitrary interaction/log retrieval, AI interaction log exposure,
DAST/executor/RCE surfaces, and critical SQLi candidates. Only anonymous GET
exposure checks are executed automatically. State-changing or executor-like
endpoints are added to the manual plan instead of being triggered.

JavaScript flow findings require a source reaching a sink. Standalone strings
or parameter-like names such as `id`, `path`, `url`, `test`, and `debug` are not
reported by themselves.

To compare with a previous audit:

```bash
python -m apisec audit https://example.com --yes --diff old_audit_results.json
```

The diff includes normal findings plus audit inventory such as new crawled URLs,
new JavaScript endpoints, new parameter hints, fingerprints, historical URLs,
and response-difference observations.

`--deep` enables a larger bounded crawl, Wayback historical URLs, and response
difference probes. `--api-mode` keeps the crawl shallow and adds API-focused
notes for JavaScript-discovered API endpoints. `--plugin path/to/check.py`
loads an optional local custom check with a `Plugin.check(result)` method; see
`examples/audit_plugin_skeleton.py`.

## Non-interactive use

```bash
python -m apisec scope validate
python -m apisec scan https://www.etsy.com --yes
python -m apisec scan https://www.etsy.com --check headers --check tls --yes
python -m apisec scan localhost:3000 --profile passive --yes
python -m apisec scan https://www.etsy.com --yes --bundle-dir report_bundles
```

## Checks

`headers` reports missing or weak security headers such as HSTS, CSP,
clickjacking protection, `nosniff`, Referrer-Policy, and Permissions-Policy.

`cookies` reports missing `Secure`, `HttpOnly`, and `SameSite` attributes on
cookies set by the scanned response.

`cors` sends a single probe with `Origin: https://evil.example` and reports
reflected origins, wildcard origins, credentialed CORS, and missing
`Vary: Origin`.

`tls` validates the HTTPS certificate, checks expiry, and reports obsolete TLS
protocol negotiation when observed.

`content` passively reviews the fetched HTML for sensitive-looking comments,
password forms served over HTTP, HTTPS pages posting forms over HTTP, and mixed
HTTP resources. It does not crawl links or submit forms.

`cache` checks for missing cache-control on dynamic-looking responses and
public caching on cookie-setting responses.

`methods` sends one OPTIONS request and reports TRACE/TRACK or advertised
state-changing methods as review items.

`debug` reports diagnostic headers such as debug tokens, runtime, environment,
framework version, and generator headers.

# Severity Guidance

Each plugin declares a `severity_guess` like `P1` or `P2-P3`. These are
rough alignments with the [Bugcrowd VRT](https://bugcrowd.com/vulnerability-rating-taxonomy/).
They are **guesses, not assertions** — the final number depends on:

- The program's specific bounty matrix (some VDPs don't pay at all).
- The real impact you can demonstrate (one record vs. many).
- Whether PII is involved.
- Whether the bug requires special preconditions to trigger.

## Rough mapping used in this repo

| Severity | Typical pattern this repo flags |
|---|---|
| **P1** | Cross-tenant write that succeeds (PATCH/PUT/DELETE on someone else's data); receipt/order PII exposure across tenants; financial-data exposure; price/inventory manipulation across shops. |
| **P2** | Cross-tenant read of private state that isn't directly PII (drafts, internal flags, billing-adjacent ledger). Scope-enforcement bypass on the OAuth layer. |
| **P3** | Excessive data exposure on a single-tenant endpoint (extra fields leak that should require additional scope). |
| **P4** | Information leaks of limited consequence (privacy-setting bypass for non-sensitive preferences, enumeration without confirmation). |
| **P5** | Informational only — Bugcrowd accepts a report but does not pay. Examples: rate-limit gaps, login enumeration, missing security headers. The framework does NOT include plugins targeting P5 — out of scope by policy. |

## Anti-patterns when assigning severity

- Claiming P1 because you got `200` once. Reproduce, then claim.
- Claiming PII when no real PII left the test boundary. "Could leak if a
  real customer existed" is theoretical and weaker.
- Stacking severity by chaining unrelated findings into one report.
  Program owners triage chains as the highest single component; you don't
  gain by bundling.

## When to NOT submit

If after triage your finding is:

- Only reproducible with very specific account state you contrived,
- Only triggers with stale/replayed credentials,
- Or is a self-attack (you using your own data against yourself with no
  privilege boundary crossed),

…it's probably not a finding. Note it locally, move on.

## Reading the JSONL log

```bash
jq -c 'select(.verdict == "CANDIDATE_BUG") | {test_id, severity_guess, observed_status}' \
   bac_results.jsonl
```

`apisec report` renders the same data into a sorted Markdown summary
suitable for a triage workbook.

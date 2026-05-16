# BAC / BOLA Testing Methodology

This is the conceptual basis behind every plugin in this framework. Read it
once before adapting `apisec` to a new target.

## What is "Broken Access Control" in an API?

OWASP API Security Top 10 (2023 edition) groups access-control failures into
two distinct categories:

- **API1: Broken Object Level Authorization (BOLA)** — the API receives a
  resource identifier (a `shop_id`, `order_id`, `user_id`, etc.) and acts on
  it WITHOUT checking that the authenticated caller actually owns or has
  permission to touch *that specific object*. The function itself was legal;
  the object reference was not.
- **API5: Broken Function Level Authorization (BFLA)** — the API exposes a
  function (typically a `POST`, `PATCH`, `DELETE`, or admin endpoint) to a
  caller whose role / token scope should not permit it, regardless of which
  object is referenced. The object was theirs; the function was not.
- **API3: Broken Object Property Level Authorization** — the API returns or
  accepts *fields* of an object that the caller should not see or modify,
  even though the object itself is legitimately accessible. Historically
  called "Excessive Data Exposure" + "Mass Assignment".

Most real-world bug-bounty findings combine two of these. For example:
"using A's token, PATCH B's listing" is BOLA (wrong object) + BFLA (write
function reachable across tenants).

## The two-account pattern

Every plugin in this repo follows the same shape:

1. You hold tokens for at least two accounts you control (labelled `A` and
   `B` in `config.yaml`).
2. The plugin spec declares `token_label: A` (the *actor*) and
   `target_account: B` (the *victim* — also yours).
3. The path template references B's IDs: `/shops/{B.shop_id}/receipts/...`.
4. The runner sends A's token at B's resource and checks the response.

If the API correctly enforces object ownership, the response is `403` or
`404`. If it returns `200` with B's data, you have a BOLA.

For BFLA/scope tests, the same skeleton works with one variation: token A is
generated with a deliberately narrow OAuth scope, and the path points at A's
own resource. Status `403` means scope is enforced; `200` means it isn't.

## What this framework explicitly does NOT do

- **Fuzzing or enumeration of IDs**. You bring two real account IDs you
  control. Iterating sequentially through `shop_id` 1..N to find one that
  responds is enumeration of third-party data — out of scope of any
  reasonable bounty program and out of scope of this tool.
- **Brute force, password spraying, captcha bypass.**
- **Denial of service.** The rate limit is 3 seconds per request by default
  and the runner aborts on `429`.
- **Production-like load.** Each plugin sends exactly one request per run.

## Why the verdict logic is simple

The runner only produces five verdicts:

| Verdict | Meaning |
|---|---|
| `DRY_RUN` | Request was not sent (default mode). |
| `NORMAL` | HTTP status matched the expected list (e.g. `403`). |
| `CANDIDATE_BUG` | Status didn't match expected, **or** the optional `custom_assessor` flagged the body. Requires manual review. |
| `INCONCLUSIVE` | Unexpected status that isn't clearly a bug (e.g. `400`, `422`). |
| `INCONCLUSIVE_STOP` | `429` or `5xx`. The runner stops; you investigate before continuing. |
| `NETWORK_ERROR` | Connection / timeout failure. |

`CANDIDATE_BUG` does not mean "you have a bug." It means "the cheap
heuristic flagged this — go read the body, decide if you have a real
finding, then write a report manually." Severity in the spec
(`severity_guess`) is a starting point, not the final call.

## Live safety gates

Dry-run is the default. A live run must be intentional:

- `scope.yaml` must exist, `authorized` must be `true`, and the target host
  must match `allowed_hosts`.
- Each network request consumes the relevant `request_budget` bucket.
- `--live` is required before any HTTP request is sent by API/BAC plugins.
- Any `POST`, `PUT`, `PATCH`, or `DELETE` also requires
  `--i-confirm-state-change`.
- Plugins marked `destructive=True` require `--i-confirm-destructive`, which
  also implies state-change confirmation.
- A safety stop (`429`, configured `5xx`, captcha/challenge marker, or WAF stop
  policy) aborts the remaining plugins in that run.

## Report bundles

Use `--bundle-dir report_bundles` to create a private bundle containing the
rendered reports, `manifest.json`, SHA-256 hashes, `scope.yaml`, `config.yaml`,
and redacted JSONL evidence. Bundle directories are mode `0700`; files are mode
`0600`.

## Per-finding workflow

When a plugin produces `CANDIDATE_BUG`:

1. Open `bac_results.jsonl`, find the event for that `test_id`.
2. Read the body. Redact PII before sharing it anywhere.
3. Reproduce manually with `curl` once more, fresh tokens, fresh session —
   confirm it isn't a stale-state artifact.
4. Try the inverse case: token B → resource A. If both directions leak, the
   bug is symmetric (probably missing check entirely); if only one direction,
   document the asymmetry — it informs root cause.
5. Determine real severity from the program's VRT (see `severity.md`),
   redact again, write the report.

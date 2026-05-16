# Roadmap

## Near Term

- Add authenticated web scan context with user-provided cookie jars and scope labels.
- Add provider templates for generic OAuth2, API key, and bearer-token APIs.
- Add optional HAR import for manual-first reproduction workflows.
- Add baseline diffing to compare two low-noise runs.
- Add JSON Schema validation for config and plugin specs.

## API Security Modules

- GraphQL introspection review with strict opt-in and single-request behavior.
- GraphQL resolver authorization checklist generation.
- OpenAPI import for route inventory without automatic fuzzing.
- Property-level authorization helpers for field allowlists.
- Pagination/resource-consumption review helpers.
- Rate-limit observation summaries from response headers.

## Reporting

- Report bundles with redacted evidence attachments.
- Bug bounty submission templates per finding type.
- CWE/OWASP/VRT mapping override files per program.
- SARIF export for internal AppSec pipelines.

## Developer Experience

- `apisec init provider` scaffolding.
- `apisec init plugin` scaffolding.
- Rich terminal progress when optional dependencies are installed.
- Pre-commit hooks for formatting and tests.

## Safety

- Per-program scope files with explicit allowed hosts and forbidden paths.
- Stronger secret detection for request/response logs.
- Configurable request budgets per run.
- Manual approval gates for any state-changing live request.

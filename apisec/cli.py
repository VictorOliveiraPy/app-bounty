"""Single CLI entry point for the framework.

Subcommands:
    config validate
    provider ping
    plugins list
    scan [target] [--check all|headers|cookies|cors|tls]
    audit <target>
    openapi import <spec>
    baseline diff <baseline.json> <current.json>
    auth login --account A|B [--scopes "..."]
    auth refresh --account A|B
    ids discover [--account A|B|all]
    test run [<test_id>...|--all] [--live] [--severity P1] [--i-confirm-destructive]
    report

Run with no args to see top-level help.
"""
import argparse
import asyncio
import json
import os
import sys
from typing import Optional

from apisec.config import load_config, validate as cfg_validate
from apisec.exceptions import ApiSecError
from apisec.plugins.registry import discover_plugins, discover_plugins_with_errors, get_plugin
from apisec.scope import SCOPE_DEFAULT_PATH, load_scope, validate_scope
from apisec.terminal import color, severity_color


def _add_global_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--config",   default="config.yaml",
                   help="Path to config.yaml (default: ./config.yaml)")
    p.add_argument("--provider", default=None,
                   help="Override default_provider from config")
    p.add_argument("--scope", default=SCOPE_DEFAULT_PATH,
                   help="Path to scope.yaml for any network traffic")


def _add_scope_arg(p: argparse.ArgumentParser) -> None:
    p.add_argument("--scope", default=argparse.SUPPRESS,
                   help="Path to scope.yaml for this command")


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="apisec",
        description="Plugin-based API security / BAC testing framework. "
                    "For AUTHORIZED testing only.")
    _add_global_args(parser)
    sp = parser.add_subparsers(dest="cmd", required=True)

    # ── config ──────────────────────────────────────────────────────────────
    p_cfg = sp.add_parser("config")
    p_cfg_sub = p_cfg.add_subparsers(dest="subcmd", required=True)
    p_cfg_sub.add_parser("validate", help="Lint config.yaml")

    # ── scope ───────────────────────────────────────────────────────────────
    p_scope = sp.add_parser("scope")
    p_scope_sub = p_scope.add_subparsers(dest="subcmd", required=True)
    p_scope_validate = p_scope_sub.add_parser("validate", help="Validate scope.yaml")
    _add_scope_arg(p_scope_validate)

    # ── provider ────────────────────────────────────────────────────────────
    p_prov = sp.add_parser("provider")
    p_prov_sub = p_prov.add_subparsers(dest="subcmd", required=True)
    p_ping = p_prov_sub.add_parser("ping", help="Smoke-test connectivity")
    _add_scope_arg(p_ping)
    p_prov_sub.add_parser("list", help="List auto-discovered provider classes")

    # ── plugins ─────────────────────────────────────────────────────────────
    p_plug = sp.add_parser("plugins")
    p_plug_sub = p_plug.add_subparsers(dest="subcmd", required=True)
    p_plug_sub.add_parser("list", help="List all registered BAC plugins")

    # ── generic web scan / wizard ──────────────────────────────────────────
    p_scan = sp.add_parser("scan", help="Interactive safe web-target scanner")
    p_scan.add_argument("target", nargs="?",
                        help="Target domain or URL. Omit to open the wizard.")
    p_scan.add_argument("--check", action="append",
                        choices=("all", "headers", "cookies", "cors", "tls",
                                 "content", "cache", "methods", "debug", "sqli"),
                        help="Check to run. Repeatable. Default asks in wizard "
                             "or runs all when --yes is used.")
    p_scan.add_argument("--profile", default="low-noise",
                        choices=("passive", "low-noise", "auth-review", "api-bac"),
                        help="Safety/profile preset. Default: low-noise.")
    p_scan.add_argument("--yes", action="store_true",
                        help="Confirm authorization and skip prompts.")
    p_scan.add_argument("--json-out", default="web_scan_results.json",
                        help="JSON output path.")
    p_scan.add_argument("--md-out", default="web_report.md",
                        help="Markdown report path.")
    p_scan.add_argument("--html-out", default="web_report.html",
                        help="HTML report path.")
    p_scan.add_argument("--timeout", type=float, default=10.0,
                        help="HTTP/TLS timeout in seconds.")
    p_scan.add_argument("--bundle-dir", default=None,
                        help="Create a private web-scan bundle under this directory.")
    _add_scope_arg(p_scan)

    # ── provider-free authorized web audit ────────────────────────────────
    p_audit = sp.add_parser(
        "audit",
        help="Provider-free authorized web audit with crawl, JS analysis, and safe parameter probes",
    )
    p_audit.add_argument("target", help="Target domain or URL")
    p_audit.add_argument("--check", action="append",
                         choices=("all", "headers", "cookies", "cors", "tls",
                                  "content", "cache", "methods", "debug", "sqli"),
                         help="Web check to run before audit inventory. Repeatable.")
    p_audit.add_argument("--profile", default="low-noise",
                         choices=("passive", "low-noise", "auth-review", "api-bac"),
                         help="Safety/profile preset. Default: low-noise.")
    p_audit.add_argument("--yes", action="store_true",
                         help="Confirm authorization and skip prompts.")
    p_audit.add_argument("--deep", action="store_true",
                         help="Enable expanded passive audit: deeper crawl, history, response diff.")
    p_audit.add_argument("--rigorous", "--strict", action="store_true", dest="rigorous",
                         help="Run a slower strict audit and put only high-confidence findings in the primary report.")
    p_audit.add_argument("--include-review-findings", action="store_true",
                         help="With --rigorous, keep review-only observations in the primary findings list too.")
    p_audit.add_argument("--api-mode", action="store_true",
                         help="Bias the audit toward API inventory and JS-discovered API endpoints.")
    p_audit.add_argument("--max-depth", type=int, default=2,
                         help="Crawler depth. Default: 2.")
    p_audit.add_argument("--max-urls", type=int, default=80,
                         help="Crawler URL cap. Default: 80.")
    p_audit.add_argument("--max-js-files", type=int, default=30,
                         help="JavaScript files to analyze. Default: 30.")
    p_audit.add_argument("--max-param-tests", type=int, default=30,
                         help="Benign query-parameter reflection probes. Default: 30.")
    p_audit.add_argument("--max-history-urls", type=int, default=100,
                         help="Historical URLs to keep from Wayback. Default: 100.")
    p_audit.add_argument("--request-budget", type=int, default=None,
                         help="Override in-memory web_scan request budget for this run.")
    p_audit.add_argument("--no-robots", action="store_true",
                         help="Do not consult robots.txt before crawling.")
    p_audit.add_argument("--no-js", action="store_true",
                         help="Skip JavaScript download/analysis.")
    p_audit.add_argument("--no-params", action="store_true",
                         help="Skip benign parameter reflection probes.")
    p_audit.add_argument("--history", action="store_true",
                         help="Include passive Wayback historical URL discovery.")
    p_audit.add_argument("--response-diff", action="store_true",
                         help="Probe benign parameter value changes for response differences.")
    p_audit.add_argument("--no-sqli", action="store_true",
                         help="Skip low-noise GET SQL injection probes.")
    p_audit.add_argument("--no-auto-fuzz", action="store_true",
                         help="Skip automatic safe GET fuzz fallback when no confirmed vulnerability is found.")
    p_audit.add_argument("--max-auto-fuzz-probes", type=int, default=30,
                         help="Maximum safe GET fuzz fallback probes to execute. Default: 30.")
    p_audit.add_argument("--no-api-focus", action="store_true",
                         help="Skip API-focused endpoint classification and safe probe planning.")
    p_audit.add_argument("--no-critical-focus", action="store_true",
                         help="Skip critical-impact focus for auth bypass, log disclosure, AI logs, DAST/RCE surfaces, and SQLi candidates.")
    p_audit.add_argument("--max-critical-probes", type=int, default=20,
                         help="Maximum safe anonymous GET critical-focus probes. Default: 20.")
    p_audit.add_argument("--no-fingerprint", action="store_true",
                         help="Skip passive technology fingerprinting.")
    p_audit.add_argument("--format", dest="formats", action="append",
                         choices=("standard", "bugcrowd", "hackerone", "all"),
                         default=[],
                         help="Additional report format. Repeatable. Standard reports are always written.")
    p_audit.add_argument("--plugin", action="append", default=[],
                         help="Path to an optional local audit plugin Python file.")
    p_audit.add_argument("--json-out", default="audit_results.json",
                         help="JSON output path.")
    p_audit.add_argument("--md-out", default="audit_report.md",
                         help="Markdown report path.")
    p_audit.add_argument("--html-out", default="audit_report.html",
                         help="HTML report path.")
    p_audit.add_argument("--diff", default=None,
                         help="Compare this audit JSON with a previous apisec artifact.")
    p_audit.add_argument("--diff-json-out", default="audit_diff.json",
                         help="Diff JSON output path when --diff is used.")
    p_audit.add_argument("--diff-md-out", default="audit_diff.md",
                         help="Diff Markdown output path when --diff is used.")
    p_audit.add_argument("--timeout", type=float, default=10.0,
                         help="HTTP/TLS timeout in seconds.")
    p_audit.add_argument("--bundle-dir", default=None,
                         help="Create a private audit bundle under this directory.")
    _add_scope_arg(p_audit)

    # ── provider-free local GUI ────────────────────────────────────────────
    p_gui = sp.add_parser("gui", help="Open local browser UI for bug bounty web reviews")
    p_gui.add_argument("--host", default="127.0.0.1",
                       help="Bind host for the local UI. Default: 127.0.0.1")
    p_gui.add_argument("--port", type=int, default=8765,
                       help="Bind port for the local UI. Default: 8765")
    p_gui.add_argument("--artifact-dir", default="gui_runs",
                       help="Directory for GUI run reports. Default: gui_runs")
    p_gui.add_argument("--no-browser", action="store_true",
                       help="Do not open the browser automatically.")

    # ── passive OpenAPI inventory ──────────────────────────────────────────
    p_openapi = sp.add_parser("openapi", help="Passive local OpenAPI tooling")
    p_openapi_sub = p_openapi.add_subparsers(dest="subcmd", required=True)
    p_openapi_import = p_openapi_sub.add_parser(
        "import", help="Import a local OpenAPI/Swagger file without network traffic")
    p_openapi_import.add_argument("spec", help="Path to local openapi.yaml/json")
    p_openapi_import.add_argument("--json-out", default="openapi_inventory.json",
                                  help="JSON inventory output path.")
    p_openapi_import.add_argument("--md-out", default="openapi_inventory.md",
                                  help="Markdown inventory output path.")
    p_openapi_import.add_argument("--bundle-dir", default=None,
                                  help="Create a private OpenAPI bundle under this directory.")
    p_openapi_security = p_openapi_sub.add_parser(
        "security", help="Passive API security review from a local OpenAPI/Swagger file")
    p_openapi_security.add_argument("spec", help="Path to local openapi.yaml/json")
    p_openapi_security.add_argument("--jwt-token", default=None,
                                    help="Optional JWT for offline algorithm/expiration/weak-secret review.")
    p_openapi_security.add_argument("--json-out", default="api_security_results.json",
                                    help="JSON API security output path.")
    p_openapi_security.add_argument("--md-out", default="api_security_report.md",
                                    help="Markdown API security report path.")
    p_openapi_security.add_argument("--bundle-dir", default=None,
                                    help="Create a private API security bundle under this directory.")

    # ── advanced safe planning ─────────────────────────────────────────────
    p_advanced = sp.add_parser(
        "advanced",
        help="Passive advanced module planning: API, OOB, IDOR, recon, fuzzing, chains, compliance",
    )
    p_advanced_sub = p_advanced.add_subparsers(dest="subcmd", required=True)
    p_advanced_plan = p_advanced_sub.add_parser(
        "plan", help="Build a safe advanced test plan without sending exploit traffic")
    p_advanced_plan.add_argument("target", help="Target domain or URL")
    p_advanced_plan.add_argument("--yes", action="store_true",
                                 help="Confirm authorization for the target.")
    p_advanced_plan.add_argument("--openapi-spec", default=None,
                                 help="Optional local OpenAPI/Swagger file.")
    p_advanced_plan.add_argument("--oob-domain", default=None,
                                 help="Optional OOB canary domain for payload planning.")
    p_advanced_plan.add_argument("--jwt-token", default=None,
                                 help="Optional JWT for offline API focus/JWT review. Raw token is not written to reports.")
    p_advanced_plan.add_argument("--scope-domain", action="append", default=[],
                                 help="Allowed scope domain. Repeatable.")
    p_advanced_plan.add_argument("--budget", type=int, default=1000,
                                 help="Request budget to use for planning. Default: 1000.")
    p_advanced_plan.add_argument("--json-out", default="advanced_plan.json",
                                 help="Advanced plan JSON output path.")
    p_advanced_plan.add_argument("--md-out", default="advanced_plan.md",
                                 help="Advanced plan Markdown output path.")
    p_advanced_plan.add_argument("--bundle-dir", default=None,
                                 help="Create a private advanced-plan bundle under this directory.")

    # ── focused RPC checks ────────────────────────────────────────────────
    p_rpc = sp.add_parser("rpc", help="Low-noise blockchain JSON-RPC focus checks")
    p_rpc_sub = p_rpc.add_subparsers(dest="subcmd", required=True)
    p_rpc_arc = p_rpc_sub.add_parser(
        "arc-testnet",
        help="Run read-only Arc testnet RPC consistency and exposure checks",
    )
    p_rpc_arc.add_argument("--yes", action="store_true",
                           help="Confirm authorization/scope and skip prompt.")
    p_rpc_arc.add_argument("--endpoint", action="append", default=[],
                           help="Override/add endpoint. Repeatable. Defaults to official Arc testnet RPC endpoints.")
    p_rpc_arc.add_argument("--timeout", type=float, default=8.0,
                           help="Per-call timeout in seconds. Default: 8.")
    p_rpc_arc.add_argument("--verify-sensitive-methods", action="store_true",
                           help="If rpc_modules reports admin/debug/txpool, verify selected read-only namespace methods and store summarized output.")
    p_rpc_arc.add_argument("--extended", action="store_true",
                           help="Run extra fixed-block correctness, one-block log, error consistency, and stale-cache checks.")
    p_rpc_arc.add_argument("--samples", type=int, default=1,
                           help="Number of eth_blockNumber samples per endpoint in --extended mode. Default: 1, max: 10.")
    p_rpc_arc.add_argument("--sample-interval", type=float, default=2.0,
                           help="Seconds between repeated block-number samples in --extended mode. Default: 2.")
    p_rpc_arc.add_argument("--json-out", default="arc_rpc_focus.json",
                           help="JSON output path.")
    p_rpc_arc.add_argument("--md-out", default="arc_rpc_focus.md",
                           help="Markdown output path.")

    # ── baseline diff ──────────────────────────────────────────────────────
    p_baseline = sp.add_parser("baseline", help="Compare local apisec artifacts")
    p_baseline_sub = p_baseline.add_subparsers(dest="subcmd", required=True)
    p_baseline_diff = p_baseline_sub.add_parser(
        "diff", help="Diff two local JSON artifacts without network traffic")
    p_baseline_diff.add_argument("baseline", help="Previous JSON artifact")
    p_baseline_diff.add_argument("current", help="Current JSON artifact")
    p_baseline_diff.add_argument("--json-out", default="baseline_diff.json",
                                 help="JSON diff output path.")
    p_baseline_diff.add_argument("--md-out", default="baseline_diff.md",
                                 help="Markdown diff output path.")
    p_baseline_diff.add_argument("--bundle-dir", default=None,
                                 help="Create a private baseline bundle under this directory.")
    p_baseline_diff.add_argument("--fail-on-added", action="store_true",
                                 help="Exit non-zero when new findings are present.")
    p_baseline_diff.add_argument("--fail-on-worse-severity", action="store_true",
                                 help="Exit non-zero when a finding severity worsens.")

    # ── auth ────────────────────────────────────────────────────────────────
    p_auth = sp.add_parser("auth")
    p_auth_sub = p_auth.add_subparsers(dest="subcmd", required=True)

    p_login = p_auth_sub.add_parser("login")
    p_login.add_argument("--account", required=True, help="Account label (A, B, ...)")
    p_login.add_argument("--scopes", default=None, help="Override default scopes")
    _add_scope_arg(p_login)

    p_refresh = p_auth_sub.add_parser("refresh")
    p_refresh.add_argument("--account", required=True)
    _add_scope_arg(p_refresh)

    # ── ids ─────────────────────────────────────────────────────────────────
    p_ids = sp.add_parser("ids")
    p_ids_sub = p_ids.add_subparsers(dest="subcmd", required=True)
    p_disc = p_ids_sub.add_parser("discover")
    p_disc.add_argument("--account", default="all",
                        help="A | B | all (default: all)")
    _add_scope_arg(p_disc)

    # ── test ────────────────────────────────────────────────────────────────
    p_test = sp.add_parser("test")
    p_test_sub = p_test.add_subparsers(dest="subcmd", required=True)
    p_run = p_test_sub.add_parser("run")
    p_run.add_argument("test_ids", nargs="*",
                       help="Specific test IDs (e.g. BAC-01). Empty + --all = all.")
    p_run.add_argument("--all", action="store_true",
                       help="Run every registered plugin")
    p_run.add_argument("--live", action="store_true",
                       help="Actually send requests. Default is DRY-RUN.")
    p_run.add_argument("--severity", default=None,
                       help="Filter by severity prefix (e.g. P1)")
    p_run.add_argument("--i-confirm-destructive", action="store_true",
                       help="Required (with --live) for destructive tests")
    p_run.add_argument("--i-confirm-state-change", action="store_true",
                       help="Required (with --live) for POST/PUT/PATCH/DELETE tests")
    _add_scope_arg(p_run)

    # ── report ──────────────────────────────────────────────────────────────
    p_report = sp.add_parser("report", help="Render BAC/API JSONL reports")
    p_report.add_argument("--json-out", default="api_report.json",
                          help="Enriched JSON output path.")
    p_report.add_argument("--html-out", default="api_report.html",
                          help="HTML output path.")
    p_report.add_argument("--bundle-dir", default=None,
                          help="Create a private report bundle under this directory.")
    _add_scope_arg(p_report)

    args = parser.parse_args(argv)
    try:
        return _dispatch(args)
    except ApiSecError as exc:
        print(f"[-] {exc}")
        return 1


def _dispatch(args: argparse.Namespace) -> int:
    if args.cmd == "config" and args.subcmd == "validate":
        return 0 if cfg_validate(args.config) else 1
    if args.cmd == "scope" and args.subcmd == "validate":
        return 0 if validate_scope(args.scope) else 1

    if args.cmd == "scan":
        return _web_scan(args)
    if args.cmd == "audit":
        return _audit(args)
    if args.cmd == "gui":
        return _gui(args)
    if args.cmd == "openapi" and args.subcmd == "import":
        return _openapi_import(args)
    if args.cmd == "openapi" and args.subcmd == "security":
        return _openapi_security(args)
    if args.cmd == "advanced" and args.subcmd == "plan":
        return _advanced_plan(args)
    if args.cmd == "rpc" and args.subcmd == "arc-testnet":
        return _rpc_arc_testnet(args)
    if args.cmd == "baseline" and args.subcmd == "diff":
        return _baseline_diff(args)

    cfg = load_config(args.config)
    # Allow --provider override
    if args.provider:
        cfg.raw["default_provider"] = args.provider

    if args.cmd == "provider" and args.subcmd == "ping":
        return _provider_ping(cfg, args)
    if args.cmd == "provider" and args.subcmd == "list":
        return _provider_list()
    if args.cmd == "plugins" and args.subcmd == "list":
        return _plugins_list(cfg)
    if args.cmd == "auth" and args.subcmd == "login":
        return _auth_login(cfg, args.account, args.scopes, args)
    if args.cmd == "auth" and args.subcmd == "refresh":
        return _auth_refresh(cfg, args.account, args)
    if args.cmd == "ids" and args.subcmd == "discover":
        return _ids_discover(cfg, args.account, args)
    if args.cmd == "test" and args.subcmd == "run":
        return _test_run(cfg, args)
    if args.cmd == "report":
        return _report(cfg, args)
    print(f"[-] Unknown command: {args.cmd} {args.subcmd}")
    return 2


# ─── handlers ──────────────────────────────────────────────────────────────
def _provider_ping(cfg, args) -> int:
    provider = cfg.load_provider(dry_run=False)
    scope = _load_scope_for_traffic(args.scope)
    try:
        ok = provider.ping(cfg.handle, scope=scope)
    except TypeError:
        scope.check_request(f"{provider.api_base}{provider.ping_path}", "provider_ping")
        ok = provider.ping(cfg.handle)
    return 0 if ok else 1


def _provider_list() -> int:
    from apisec.providers.registry import discover_provider_classes

    providers = discover_provider_classes()
    if not providers:
        print("[!] No provider classes discovered.")
        return 1
    print(f"{'NAME':<16} CLASS")
    for provider in providers:
        print(f"{provider.name:<16} {provider.class_path}")
    return 0


def _plugins_list(cfg) -> int:
    pconf = cfg.provider_config()
    result = discover_plugins_with_errors(
        pconf["plugins_module"] if "plugins_module" in pconf
        else f"apisec.plugins.{cfg.default_provider}")
    if result.errors:
        for error in result.errors:
            print(f"[!] {error}")
    if not result.specs:
        print("[!] No plugins registered for provider.")
        return 1
    print(f"{'ID':<10} {'SEV':<6} {'METHOD':<7} {'PATH':<55} OWASP")
    for spec in result.specs:
        marker = "[D]" if spec.destructive else "   "
        print(f"{spec.test_id:<10} {spec.severity_guess:<6} {spec.method:<7} "
              f"{spec.path_template[:55]:<55} {spec.owasp_category} {marker}")
    return 0


def _auth_login(cfg, label: str, override_scopes: Optional[str], args) -> int:
    from apisec.auth.oauth_pkce import OAuth2PKCEFlow
    from apisec.auth.token_store import save_tokens

    pconf = cfg.provider_config()
    auth_cfg = pconf["auth"]
    client_id = os.environ.get(auth_cfg["client_id_env"])
    if not client_id:
        print(f"[-] Set {auth_cfg['client_id_env']} env var first.")
        return 1
    scopes = override_scopes or auth_cfg.get("default_scopes", {}).get(label, "")
    if not scopes:
        print(f"[-] No scopes defined for account '{label}' and none passed.")
        return 1
    account = cfg.account(label)
    scope = _load_scope_for_traffic(args.scope)
    flow = OAuth2PKCEFlow(auth_cfg, client_id=client_id, scope=scope)
    token_data = flow.run(scopes=scopes)
    save_tokens(token_data, account.token_file)
    print(f"[+] Tokens saved to {account.token_file}.")
    print( "[!] Reminder: never commit .tokens_*.json files.")
    return 0


def _auth_refresh(cfg, label: str, args) -> int:
    from apisec.auth.oauth_pkce import OAuth2PKCEFlow
    from apisec.auth.token_store import load_tokens, save_tokens

    pconf = cfg.provider_config()
    auth_cfg = pconf["auth"]
    client_id = os.environ.get(auth_cfg["client_id_env"])
    if not client_id:
        print(f"[-] Set {auth_cfg['client_id_env']} env var first.")
        return 1
    account = cfg.account(label)
    tokens = load_tokens(account.token_file)
    scope = _load_scope_for_traffic(args.scope)
    flow = OAuth2PKCEFlow(auth_cfg, client_id=client_id, scope=scope)
    new = flow.refresh(tokens["refresh_token"])
    save_tokens(new, account.token_file)
    print(f"[+] Refreshed and saved to {account.token_file}.")
    return 0


def _ids_discover(cfg, which: str, args) -> int:
    from apisec.auth.token_store import load_tokens

    provider = cfg.load_provider(dry_run=False)
    scope = _load_scope_for_traffic(args.scope)
    labels = [a.label for a in cfg.accounts] if which == "all" else [which]
    result: dict = {}
    for label in labels:
        account = cfg.account(label)
        tokens = load_tokens(account.token_file)
        print(f"\n=== Discovering IDs for account {label} ({account.token_file}) ===")
        try:
            ids = provider.discover_ids(label, tokens["access_token"], cfg.handle,
                                        rate_delay=cfg.rate_delay, scope=scope)
        except TypeError:
            scope.assert_url(provider.api_base, purpose="discovery")
            ids = provider.discover_ids(label, tokens["access_token"], cfg.handle,
                                        rate_delay=cfg.rate_delay)
        result[label] = ids
        print(json.dumps(ids, indent=2))
    with open(cfg.ids_file, "w") as f:
        json.dump(result, f, indent=2)
    os.chmod(cfg.ids_file, 0o600)
    print(f"\n[+] IDs saved to {cfg.ids_file} (mode 600).")
    return 0


def _test_run(cfg, args) -> int:
    from apisec.runner import run_test
    pconf = cfg.provider_config()
    plugins = discover_plugins(pconf.get("plugins_module",
                                          f"apisec.plugins.{cfg.default_provider}"))

    # Select set to run
    if args.all or not args.test_ids:
        if not args.all and not args.test_ids:
            print("[-] Provide test IDs or pass --all.")
            return 2
        selected = plugins
    else:
        selected = []
        for tid in args.test_ids:
            p = get_plugin(plugins, tid)
            if not p:
                print(f"[-] Unknown test_id: {tid}")
                return 2
            selected.append(p)
    if args.severity:
        selected = [s for s in selected
                    if s.severity_guess.startswith(args.severity)]
        if not selected:
            print(f"[!] No plugins match severity={args.severity}.")
            return 0

    dry_run = not args.live
    scope = _load_scope_for_traffic(args.scope) if args.live else None
    state_confirmed = args.i_confirm_state_change or args.i_confirm_destructive
    print(f"[*] Mode: {'DRY-RUN' if dry_run else 'LIVE'}    "
          f"Plugins: {len(selected)}    "
          f"Destructive guard: {'OFF' if args.i_confirm_destructive else 'ON'}    "
          f"State-change guard: {'OFF' if state_confirmed else 'ON'}")

    for spec in selected:
        ev = run_test(spec, cfg, dry_run=dry_run,
                      allow_destructive=args.i_confirm_destructive,
                      allow_state_change=state_confirmed,
                      scope=scope)
        if not dry_run and ev.get("verdict") == "INCONCLUSIVE_STOP":
            print("[safety-stop] Stopping remaining plugins for this run.")
            return 1
    return 0


def _report(cfg, args=None) -> int:
    from apisec.reporting import render, render_html, render_json
    from apisec.bundles import create_bundle

    md = render(cfg.jsonl_log, cfg.report_file)
    json_out = render_json(cfg.jsonl_log, getattr(args, "json_out", "api_report.json"))
    html_out = render_html(cfg.jsonl_log, getattr(args, "html_out", "api_report.html"))
    bundle = None
    if getattr(args, "bundle_dir", None):
        scope = load_scope(getattr(args, "scope", SCOPE_DEFAULT_PATH), required=False)
        bundle = create_bundle(
            args.bundle_dir,
            "api-report",
            [md, json_out, html_out, cfg.path, scope.path if scope else None],
            metadata={"jsonl_log": cfg.jsonl_log, "project": cfg.project_name},
            scope=scope,
            redacted_jsonl=cfg.jsonl_log,
        )
    print(f"[+] Reports written: {md}, {json_out}, {html_out}")
    if bundle:
        print(f"[+] Bundle written: {bundle}")
    return 0


def _web_scan(args: argparse.Namespace) -> int:
    from apisec.webscan import expand_checks, run_web_scan, write_scan_reports
    from apisec.bundles import create_bundle

    target = args.target
    checks = args.check

    if not target:
        print("apisec web scan — authorized targets only")
        target = input("Target domain/URL: ").strip()

    if not checks:
        if args.yes:
            checks = ["all"]
        else:
            checks = [_prompt_scan_choice()]

    if not args.yes:
        print("\nThis sends low-noise HTTP requests to the target.")
        confirm = input("Do you confirm you are authorized to test this target? [y/N]: ")
        if confirm.strip().lower() not in {"y", "yes", "s", "sim"}:
            print("[-] Scan cancelled.")
            return 1

    try:
        scope = _load_scope_for_traffic(args.scope)
        selected = expand_checks(checks)
        result = run_web_scan(target, selected, timeout=args.timeout,
                              profile_name=args.profile, scope=scope)
    except Exception as exc:
        print(f"[-] Scan failed: {exc}")
        return 1

    json_path, md_path, html_path = write_scan_reports(
        result, json_path=args.json_out, md_path=args.md_out,
        html_path=args.html_out)
    if getattr(args, "bundle_dir", None):
        bundle = create_bundle(
            args.bundle_dir,
            "web-scan",
            [json_path, md_path, html_path, args.scope],
            metadata={
                "target": result.target,
                "final_url": result.final_url,
                "status_code": result.status_code,
                "profile": result.profile,
                "checks_run": result.checks_run,
            },
            scope=scope,
        )
        print(f"[+] Bundle written: {bundle}")
    _print_scan_summary(result, json_path, md_path, html_path)
    return 0


def _audit(args: argparse.Namespace) -> int:
    from apisec.audit_plugins import run_audit_plugins
    from apisec.audit import run_web_audit, write_audit_reports
    from apisec.baseline import diff_files
    from apisec.bugbounty_formatter import write_bugbounty_reports
    from apisec.bundles import create_bundle
    from apisec.findings import sort_findings
    from apisec.rigor import split_findings_for_rigor

    if not args.yes:
        print("\nThis runs low-noise web checks, a bounded crawler, JS analysis, "
              "and benign parameter reflection probes.")
        confirm = input("Do you confirm you are authorized to test this target? [y/N]: ")
        if confirm.strip().lower() not in {"y", "yes", "s", "sim"}:
            print("[-] Audit cancelled.")
            return 1

    try:
        scope = _load_scope_for_traffic(args.scope)
        if args.request_budget is not None:
            scope.request_budget["web_scan"] = int(args.request_budget)
        max_depth = args.max_depth
        max_urls = args.max_urls
        max_js_files = args.max_js_files
        max_param_tests = args.max_param_tests
        max_history_urls = args.max_history_urls
        max_critical_probes = args.max_critical_probes
        timeout = args.timeout
        include_history = args.history or args.deep or args.rigorous
        response_diff = args.response_diff or args.deep or args.rigorous
        if args.deep:
            max_depth = max(max_depth, 3)
            max_urls = max(max_urls, 180)
            max_js_files = max(max_js_files, 60)
            max_param_tests = max(max_param_tests, 60)
            scope.request_budget["web_scan"] = max(scope.request_budget.get("web_scan", 0), 240)
        if args.rigorous:
            max_depth = max(max_depth, 4)
            max_urls = max(max_urls, 500)
            max_js_files = max(max_js_files, 150)
            max_param_tests = max(max_param_tests, 150)
            max_history_urls = max(max_history_urls, 500)
            max_critical_probes = max(max_critical_probes, 60)
            timeout = max(timeout, 15.0)
            scope.request_budget["web_scan"] = max(scope.request_budget.get("web_scan", 0), 800)
        if args.api_mode and not args.rigorous:
            max_depth = min(max_depth, 1)
        confirmed_only = args.rigorous and not args.include_review_findings
        result = asyncio.run(run_web_audit(
            args.target,
            args.check,
            timeout=timeout,
            profile_name=args.profile,
            scope=scope,
            max_depth=max_depth,
            max_urls=max_urls,
            respect_robots_txt=not args.no_robots,
            analyze_js=not args.no_js,
            probe_params=not args.no_params,
            response_diff=response_diff,
            probe_sqli=not args.no_sqli,
            auto_fuzz=not args.no_auto_fuzz,
            max_auto_fuzz_probes=args.max_auto_fuzz_probes,
            api_focus=not args.no_api_focus,
            critical_focus=not args.no_critical_focus,
            max_critical_probes=max_critical_probes,
            fingerprint=not args.no_fingerprint,
            include_history=include_history,
            api_mode=args.api_mode,
            max_js_files=max_js_files,
            max_param_tests=max_param_tests,
            max_history_urls=max_history_urls,
            rigorous=args.rigorous,
            confirmed_only=confirmed_only,
        ))
        if args.plugin:
            plugin_runs = run_audit_plugins(result, args.plugin)
            for plugin_run in plugin_runs:
                if plugin_run.error:
                    result.notes.append(f"Plugin {plugin_run.name} failed: {plugin_run.error}")
                else:
                    result.notes.append(
                        f"Plugin {plugin_run.name} returned {len(plugin_run.findings)} finding(s)."
                    )
                    result.findings.extend(plugin_run.findings)
            if args.rigorous:
                split = split_findings_for_rigor(
                    [*result.findings, *result.review_findings],
                    confirmed_only=confirmed_only,
                )
                result.findings = split.reported
                result.strict_findings = split.strict
                result.review_findings = split.review
            else:
                result.findings = sort_findings(result.findings)
    except Exception as exc:
        print(f"[-] Audit failed: {exc}")
        return 1

    json_path, md_path, html_path = write_audit_reports(
        result,
        json_path=args.json_out,
        md_path=args.md_out,
        html_path=args.html_out,
    )
    extra_reports = write_bugbounty_reports(
        result,
        formats=args.formats,
        output_prefix=os.path.splitext(args.json_out)[0].replace("_results", ""),
    )
    diff_result = None
    if getattr(args, "diff", None):
        try:
            diff_result = diff_files(
                args.diff,
                json_path,
                json_out=args.diff_json_out,
                md_out=args.diff_md_out,
            )
        except Exception as exc:
            print(f"[!] Diff failed: {exc}")
    bundle = None
    if getattr(args, "bundle_dir", None):
        bundle = create_bundle(
            args.bundle_dir,
            "web-audit",
            [
                json_path,
                md_path,
                html_path,
                *extra_reports.values(),
                args.diff_json_out,
                args.diff_md_out,
                args.scope,
            ],
            metadata={
                "target": result.target,
                "final_url": result.final_url,
                "profile": result.profile,
                "checks_run": result.checks_run,
                "diff_baseline": args.diff,
                "rigorous": result.strict_mode,
                "confirmed_only": result.confirmed_only,
            },
            scope=scope,
        )
    _print_audit_summary(result, json_path, md_path, html_path, bundle, diff_result,
                         extra_reports)
    return 0


def _gui(args: argparse.Namespace) -> int:
    from apisec.gui import serve_gui

    return serve_gui(
        host=args.host,
        port=args.port,
        open_browser=not args.no_browser,
        artifact_dir=args.artifact_dir,
    )


def _openapi_import(args: argparse.Namespace) -> int:
    from apisec.bundles import create_bundle
    from apisec.openapi import import_openapi

    try:
        inventory = import_openapi(args.spec, json_out=args.json_out, md_out=args.md_out)
    except (OSError, ValueError) as exc:
        print(f"[-] OpenAPI import failed: {exc}")
        return 1

    bundle = None
    if getattr(args, "bundle_dir", None):
        bundle = create_bundle(
            args.bundle_dir,
            "openapi-import",
            [args.spec, args.json_out, args.md_out],
            metadata={
                "source": args.spec,
                "title": inventory.get("title"),
                "summary": inventory.get("summary"),
                "passive": True,
            },
        )
    _print_openapi_summary(inventory, args.json_out, args.md_out, bundle)
    return 0


def _openapi_security(args: argparse.Namespace) -> int:
    from apisec.api_security import analyze_api_security
    from apisec.bundles import create_bundle

    try:
        result = analyze_api_security(
            args.spec,
            jwt_token=args.jwt_token,
            json_out=args.json_out,
            md_out=args.md_out,
        )
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"[-] API security review failed: {exc}")
        return 1

    bundle = None
    if getattr(args, "bundle_dir", None):
        bundle = create_bundle(
            args.bundle_dir,
            "api-security",
            [args.spec, args.json_out, args.md_out],
            metadata={
                "source": args.spec,
                "summary": result.get("summary"),
                "passive": True,
                "jwt_analyzed": bool(result.get("jwt")),
            },
        )
    _print_api_security_summary(result, args.json_out, args.md_out, bundle)
    return 0


def _advanced_plan(args: argparse.Namespace) -> int:
    from apisec.advanced_plan import (
        build_advanced_plan,
        write_advanced_json,
        write_advanced_markdown,
    )
    from apisec.bundles import create_bundle

    confirmed = bool(args.yes)
    if not confirmed:
        print("\nThis builds passive advanced module plans for authorized testing.")
        confirm = input("Do you confirm you are authorized to test this target? [y/N]: ")
        if confirm.strip().lower() not in {"y", "yes", "s", "sim"}:
            print("[-] Advanced plan cancelled.")
            return 1
        confirmed = True
    try:
        plan = build_advanced_plan(
            args.target,
            openapi_spec=args.openapi_spec,
            canary_domain=args.oob_domain,
            jwt_token=args.jwt_token,
            scope_domains=args.scope_domain,
            authorization_confirmed=confirmed,
            budget=args.budget,
        )
        write_advanced_json(plan, args.json_out)
        write_advanced_markdown(plan, args.md_out)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"[-] Advanced plan failed: {exc}")
        return 1

    bundle = None
    if getattr(args, "bundle_dir", None):
        bundle = create_bundle(
            args.bundle_dir,
            "advanced-plan",
            [args.openapi_spec, args.json_out, args.md_out],
            metadata={
                "target": args.target,
                "summary": plan.get("summary"),
                "passive": True,
            },
        )
    _print_advanced_plan_summary(plan, args.json_out, args.md_out, bundle)
    return 0


def _rpc_arc_testnet(args: argparse.Namespace) -> int:
    from apisec.rpc_focus import run_arc_rpc_focus, write_rpc_focus_reports

    if not args.yes:
        confirm = input(
            "[?] Confirm you are operating under the Arc testnet bounty/rules "
            "and want read-only JSON-RPC probes only? [y/N] "
        )
        if confirm.strip().lower() not in {"y", "yes", "s", "sim"}:
            print("[-] RPC focus cancelled.")
            return 1

    report = run_arc_rpc_focus(
        args.endpoint or None,
        timeout=args.timeout,
        verify_sensitive_methods=args.verify_sensitive_methods,
        extended=args.extended,
        samples=args.samples,
        sample_interval=args.sample_interval,
    )
    json_path, md_path = write_rpc_focus_reports(
        report,
        json_path=args.json_out,
        md_path=args.md_out,
    )
    _print_rpc_focus_summary(report, json_path, md_path)
    return 0


def _baseline_diff(args: argparse.Namespace) -> int:
    from apisec.baseline import diff_files
    from apisec.bundles import create_bundle

    try:
        result = diff_files(args.baseline, args.current,
                            json_out=args.json_out, md_out=args.md_out)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"[-] Baseline diff failed: {exc}")
        return 1

    bundle = None
    if getattr(args, "bundle_dir", None):
        bundle = create_bundle(
            args.bundle_dir,
            "baseline-diff",
            [args.baseline, args.current, args.json_out, args.md_out],
            metadata={
                "baseline": args.baseline,
                "current": args.current,
                "summary": result.get("summary"),
                "passive": True,
            },
        )
    _print_baseline_summary(result, args.json_out, args.md_out, bundle)
    if args.fail_on_added and result["summary"]["added"]:
        return 1
    if args.fail_on_worse_severity:
        if any(item.get("direction") == "worsened"
               for item in result.get("severity_changed") or []):
            return 1
    return 0


def _load_scope_for_traffic(path: str):
    try:
        return load_scope(path, required=True)
    except ApiSecError:
        raise


def _prompt_scan_choice() -> str:
    print("\nWhat do you want to check?")
    print("  1. all      — headers, cookies, CORS, TLS, content, cache, methods, debug")
    print("  2. headers  — CSP/HSTS/clickjacking/referrer/etc.")
    print("  3. cookies  — Secure/HttpOnly/SameSite flags")
    print("  4. cors     — reflected/wildcard CORS")
    print("  5. tls      — cert validity and protocol")
    print("  6. content  — passive HTML comments/forms/mixed-content review")
    print("  7. cache    — cache-control on dynamic responses")
    print("  8. methods  — low-noise OPTIONS method review")
    print("  9. debug    — debug/diagnostic response headers")
    choice = input("Choose 1-9: ").strip().lower()
    return {
        "1": "all",
        "all": "all",
        "2": "headers",
        "headers": "headers",
        "3": "cookies",
        "cookies": "cookies",
        "4": "cors",
        "cors": "cors",
        "5": "tls",
        "tls": "tls",
        "6": "content",
        "content": "content",
        "7": "cache",
        "cache": "cache",
        "8": "methods",
        "methods": "methods",
        "9": "debug",
        "debug": "debug",
    }.get(choice, "all")


def _print_scan_summary(result, json_path: str, md_path: str,
                        html_path: Optional[str]) -> None:
    print("\n[+] Web scan complete")
    print(f"    Target:    {result.target}")
    print(f"    Final URL: {result.final_url}")
    print(f"    Status:    {result.status_code}")
    reports = f"{json_path}, {md_path}"
    if html_path:
        reports += f", {html_path}"
    print(f"    Reports:   {reports}")

    counts: dict[str, int] = {}
    for finding in result.findings:
        counts[finding.severity] = counts.get(finding.severity, 0) + 1
    if counts:
        ordered = ", ".join(
            f"{sev}={counts[sev]}" for sev in ("high", "medium", "low", "info")
            if sev in counts)
        print(f"    Findings:  {ordered}")
        for finding in result.findings[:8]:
            sev = color(finding.severity.upper(), severity_color(finding.severity))
            print(f"      [{sev}] {finding.title} "
                  f"({finding.category}, confidence={finding.confidence_score:.2f})")
        if len(result.findings) > 8:
            print(f"      ... {len(result.findings) - 8} more in {md_path}")
    else:
        print("    Findings:  none in selected checks")


def _print_audit_summary(result, json_path: str, md_path: str,
                         html_path: Optional[str], bundle: Optional[str],
                         diff_result: Optional[dict] = None,
                         extra_reports: Optional[dict[str, str]] = None) -> None:
    print("\n[+] Web audit complete")
    print(f"    Target:    {result.target}")
    print(f"    Final URL: {result.final_url}")
    print(f"    Crawled:   {len(result.crawl.urls) if result.crawl else 0} URL(s)")
    print(f"    Forms:     {len(result.crawl.forms) if result.crawl else 0}")
    print(f"    JS files:  {len(result.javascript)}")
    print(f"    Param hints: {len(result.parameter_hints)}")
    print(f"    Param probes: {result.parameter_probes.tested}")
    print(f"    Response diff probes: {result.response_diffs.tested}")
    print(f"    Auto fuzz: {result.auto_fuzz.executed} executed, "
          f"{len(result.auto_fuzz.observations)} observation(s)")
    if getattr(result, "api_focus", None):
        api_focus = result.api_focus.to_dict()
        print(f"    API focus: {api_focus.get('endpoint_count', 0)} endpoint(s), "
              f"{len(api_focus.get('category_counts') or {})} category group(s)")
    if getattr(result, "critical_focus", None):
        critical_focus = result.critical_focus.to_dict()
        print(f"    Critical focus: {critical_focus.get('candidate_count', 0)} candidate(s), "
              f"{critical_focus.get('executed_probes', 0)} safe probe(s), "
              f"{len(critical_focus.get('observations') or [])} exposure signal(s)")
    print(f"    Technologies: {len(result.fingerprints)}")
    print(f"    Historical URLs: {len(result.historical_urls)}")
    if result.strict_mode:
        print(f"    Strict findings: {len(result.strict_findings)}")
        print(f"    Review queue: {len(result.review_findings)}")
    reports = f"{json_path}, {md_path}"
    if html_path:
        reports += f", {html_path}"
    print(f"    Reports:   {reports}")
    if bundle:
        print(f"    Bundle:    {bundle}")
    if extra_reports:
        print("    Extra reports: " + ", ".join(extra_reports.values()))
    if diff_result:
        summary = diff_result.get("summary") or {}
        print(f"    Diff:      added={summary.get('added', 0)}, "
              f"resolved={summary.get('resolved', 0)}, "
              f"evidence_changed={summary.get('evidence_changed', 0)}, "
              f"severity_changed={summary.get('severity_changed', 0)}")
    counts: dict[str, int] = {}
    for finding in result.findings:
        counts[finding.severity] = counts.get(finding.severity, 0) + 1
    if counts:
        ordered = ", ".join(
            f"{sev}={counts[sev]}" for sev in ("critical", "high", "medium", "low", "info")
            if sev in counts)
        print(f"    Findings:  {ordered}")
        for finding in result.findings[:8]:
            sev = color(finding.severity.upper(), severity_color(finding.severity))
            print(f"      [{sev}] {finding.title} "
                  f"({finding.category}, confidence={finding.confidence_score:.2f})")
        if len(result.findings) > 8:
            print(f"      ... {len(result.findings) - 8} more in {md_path}")
    else:
        print("    Findings:  none in selected audit checks")


def _print_openapi_summary(inventory: dict, json_path: str, md_path: str,
                           bundle: Optional[str]) -> None:
    summary = inventory.get("summary") or {}
    risk_counts = summary.get("risk_note_counts") or {}
    print("\n[+] OpenAPI import complete")
    print(f"    Source:     {inventory.get('source')}")
    print(f"    Operations: {summary.get('operation_count', 0)}")
    print(f"    Public ops: {summary.get('public_operation_count', 0)}")
    ordered = ", ".join(
        f"{sev}={risk_counts[sev]}"
        for sev in ("high", "medium", "low", "info")
        if risk_counts.get(sev)
    )
    print(f"    Risk notes: {ordered or 'none'}")
    print(f"    Reports:    {json_path}, {md_path}")
    if bundle:
        print(f"    Bundle:     {bundle}")


def _print_api_security_summary(result: dict, json_path: str, md_path: str,
                                bundle: Optional[str]) -> None:
    summary = result.get("summary") or {}
    severity_counts = summary.get("severity_counts") or {}
    print("\n[+] API security review complete")
    print(f"    Source:     {result.get('source')}")
    print(f"    Operations: {summary.get('operation_count', 0)}")
    print(f"    Findings:   {summary.get('finding_count', 0)}")
    print(f"    Probes:     {summary.get('safe_probe_count', 0)} safe manual suggestion(s)")
    print(f"    API focus:  {summary.get('api_focus_endpoints', 0)} endpoint(s)")
    ordered = ", ".join(
        f"{sev}={severity_counts[sev]}"
        for sev in ("critical", "high", "medium", "low", "info")
        if severity_counts.get(sev)
    )
    print(f"    Severity:   {ordered or 'none'}")
    if summary.get("jwt_analyzed"):
        jwt = result.get("jwt") or {}
        print(f"    JWT:        alg={jwt.get('alg')}, exp={jwt.get('has_exp')}, "
              f"weak_secret={jwt.get('weak_secret_matched')}")
    print(f"    Reports:    {json_path}, {md_path}")
    if bundle:
        print(f"    Bundle:     {bundle}")


def _print_advanced_plan_summary(plan: dict, json_path: str, md_path: str,
                                 bundle: Optional[str]) -> None:
    summary = plan.get("summary") or {}
    print("\n[+] Advanced safe plan complete")
    print(f"    Target:       {plan.get('target')}")
    print(f"    API findings: {summary.get('api_findings', 0)}")
    print(f"    API focus:    {summary.get('api_focus_endpoints', 0)} endpoint(s)")
    print(f"    Critical:     {summary.get('critical_focus_candidates', 0)} candidate(s)")
    print(f"    IDOR leads:   {summary.get('idor_candidates', 0)}")
    print(f"    Fuzz probes:  {summary.get('fuzzing_probes', 0)}")
    print(f"    OOB payloads: {summary.get('oob_payloads', 0)}")
    print(f"    Chains:       {summary.get('chains', 0)}")
    print(f"    Compliance:   {'allowed' if summary.get('compliance_allowed') else 'review required'}")
    print(f"    Reports:      {json_path}, {md_path}")
    if bundle:
        print(f"    Bundle:       {bundle}")


def _print_rpc_focus_summary(report, json_path: str, md_path: str) -> None:
    print("\n[+] Arc RPC focus complete")
    print(f"    Endpoints:  {len(report.endpoints)}")
    print(f"    Calls:      {len(report.calls)} read-only JSON-RPC call(s)")
    print(f"    Block cmp:  {report.exact_block_number}")
    print(f"    Reports:    {json_path}, {md_path}")
    counts: dict[str, int] = {}
    for finding in report.findings:
        counts[finding.severity] = counts.get(finding.severity, 0) + 1
    ordered = ", ".join(
        f"{sev}={counts[sev]}"
        for sev in ("critical", "high", "medium", "low", "info")
        if counts.get(sev)
    )
    print(f"    Findings:   {ordered or 'none'}")
    for finding in report.findings[:6]:
        sev = color(finding.severity.upper(), severity_color(finding.severity))
        print(f"      [{sev}] {finding.title} ({finding.check})")


def _print_baseline_summary(result: dict, json_path: str, md_path: str,
                            bundle: Optional[str]) -> None:
    summary = result.get("summary") or {}
    print("\n[+] Baseline diff complete")
    print(f"    Baseline: {result.get('baseline_path')}")
    print(f"    Current:  {result.get('current_path')}")
    print(f"    Added:    {summary.get('added', 0)}")
    print(f"    Resolved: {summary.get('resolved', 0)}")
    print(f"    Changed:  evidence={summary.get('evidence_changed', 0)}, "
          f"severity={summary.get('severity_changed', 0)}")
    print(f"    Reports:  {json_path}, {md_path}")
    if bundle:
        print(f"    Bundle:   {bundle}")

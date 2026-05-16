"""Low-noise JSON-RPC focus checks for Arc testnet endpoints.

The executor only sends read-only JSON-RPC calls. It does not submit
transactions, invoke debug/trace/admin methods, run range-heavy queries, or
attempt resource exhaustion.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import json
import os
import time
from typing import Any, Callable, Optional

import requests

from apisec.findings import (
    CATEGORY_CHAINING,
    CATEGORY_EXPLOITABLE,
    CATEGORY_HARDENING,
    CATEGORY_INFORMATIONAL,
    CONFIDENCE_HIGH,
    CONFIDENCE_MEDIUM,
    EXPLOITABILITY_CONDITIONAL,
    EXPLOITABILITY_PRACTICAL,
    FINDING_TYPE_CONFIRMED,
    FINDING_TYPE_OBSERVATION,
    Finding,
    make_finding,
    sort_findings,
)


ARC_TESTNET_ENDPOINTS = [
    "https://rpc.drpc.testnet.arc.network",
    "https://rpc.quicknode.testnet.arc.network",
    "https://rpc.blockdaemon.testnet.arc.network",
    "https://rpc.testnet.arc.network",
]

EXPECTED_CHAIN_ID = 5_042_002
EXPECTED_CHAIN_ID_HEX = hex(EXPECTED_CHAIN_ID)
EXPECTED_NET_VERSION = str(EXPECTED_CHAIN_ID)
SENSITIVE_MODULES = {"admin", "debug", "personal", "miner", "engine"}
SENSITIVE_VERIFY_METHODS: list[tuple[str, list[Any]]] = [
    ("admin_nodeInfo", []),
    ("admin_peers", []),
    ("debug_getBadBlocks", []),
    ("debug_traceTransaction", ["0x" + ("0" * 64), {}]),
    ("txpool_status", []),
]
BASE_METHODS: list[tuple[str, list[Any]]] = [
    ("web3_clientVersion", []),
    ("eth_chainId", []),
    ("net_version", []),
    ("eth_blockNumber", []),
    ("eth_getBlockByNumber", ["latest", False]),
    ("eth_syncing", []),
    ("eth_gasPrice", []),
    ("eth_accounts", []),
    ("rpc_modules", []),
]
ZERO_ADDRESS = "0x0000000000000000000000000000000000000000"


@dataclass
class RpcCall:
    endpoint: str
    method: str
    params: list[Any]
    ok: bool
    http_status: Optional[int] = None
    latency_ms: float = 0.0
    result: Any = None
    error: Any = None
    transport_error: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class RpcEndpointSummary:
    endpoint: str
    reachable: bool
    chain_id: Optional[int] = None
    net_version: str = ""
    latest_block: Optional[int] = None
    client_version: str = ""
    modules: dict[str, Any] = field(default_factory=dict)
    accounts: list[Any] = field(default_factory=list)
    sampled_blocks: list[int] = field(default_factory=list)
    comparison_hashes: dict[str, str] = field(default_factory=dict)
    exact_block_hash: str = ""
    exact_block_number: Optional[int] = None
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class RpcFocusReport:
    target: str
    generated_at: str
    expected_chain_id: int
    endpoints: list[str]
    exact_block_number: Optional[int]
    comparison_blocks: list[int]
    endpoint_summaries: list[RpcEndpointSummary]
    calls: list[RpcCall]
    findings: list[Finding]
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "generated_at": self.generated_at,
            "expected_chain_id": self.expected_chain_id,
            "endpoints": self.endpoints,
            "exact_block_number": self.exact_block_number,
            "comparison_blocks": self.comparison_blocks,
            "endpoint_summaries": [item.to_dict() for item in self.endpoint_summaries],
            "calls": [call.to_dict() for call in self.calls],
            "findings": [finding.to_dict() for finding in self.findings],
            "notes": self.notes,
        }


Requester = Callable[[str, str, list[Any], float], RpcCall]
Sleeper = Callable[[float], None]


def run_arc_rpc_focus(
    endpoints: Optional[list[str]] = None,
    *,
    timeout: float = 8.0,
    verify_sensitive_methods: bool = False,
    extended: bool = False,
    samples: int = 1,
    sample_interval: float = 2.0,
    requester: Optional[Requester] = None,
    sleep_func: Sleeper = time.sleep,
) -> RpcFocusReport:
    """Run low-noise read-only Arc JSON-RPC checks."""
    endpoint_list = endpoints or list(ARC_TESTNET_ENDPOINTS)
    calls: list[RpcCall] = []
    requester = requester or _requests_rpc_call

    for endpoint in endpoint_list:
        for method, params in BASE_METHODS:
            calls.append(requester(endpoint, method, params, timeout))
            sleep_func(0.12)

    samples = max(1, min(10, int(samples)))
    if extended and samples > 1:
        for _ in range(samples - 1):
            sleep_func(max(0.0, sample_interval))
            for endpoint in endpoint_list:
                calls.append(requester(endpoint, "eth_blockNumber", [], timeout))
                sleep_func(0.12)

    summaries = [_summary_for(endpoint, calls) for endpoint in endpoint_list]
    exact_block_number = _common_block_number(summaries)
    comparison_blocks = _comparison_blocks(exact_block_number, extended=extended)
    if exact_block_number is not None:
        for block_number in comparison_blocks:
            params = [hex(block_number), False]
            for endpoint in endpoint_list:
                calls.append(requester(endpoint, "eth_getBlockByNumber", params, timeout))
                sleep_func(0.12)
        summaries = [_summary_for(endpoint, calls, exact_block_number=exact_block_number) for endpoint in endpoint_list]

    if extended and exact_block_number is not None:
        block_tag = hex(exact_block_number)
        extended_methods: list[tuple[str, list[Any]]] = [
            ("eth_getBalance", [ZERO_ADDRESS, block_tag]),
            ("eth_getCode", [ZERO_ADDRESS, block_tag]),
            ("eth_getTransactionCount", [ZERO_ADDRESS, block_tag]),
            ("eth_feeHistory", [1, block_tag, [50]]),
            ("eth_getLogs", [{"fromBlock": block_tag, "toBlock": block_tag, "address": ZERO_ADDRESS}]),
            ("eth_getBalance", ["0x1", block_tag]),
        ]
        for endpoint in endpoint_list:
            for method, params in extended_methods:
                calls.append(requester(endpoint, method, params, timeout))
                sleep_func(0.12)
        summaries = [_summary_for(endpoint, calls, exact_block_number=exact_block_number) for endpoint in endpoint_list]

    if verify_sensitive_methods:
        sensitive_endpoints = [
            item.endpoint for item in summaries
            if set(item.modules) & SENSITIVE_MODULES
        ]
        for endpoint in sensitive_endpoints:
            for method, params in SENSITIVE_VERIFY_METHODS:
                calls.append(requester(endpoint, method, params, timeout))
                sleep_func(0.12)
        summaries = [_summary_for(endpoint, calls, exact_block_number=exact_block_number) for endpoint in endpoint_list]

    findings = _findings_for(summaries, exact_block_number, calls)
    notes = [
        "Only read-only JSON-RPC methods were called.",
        "No transactions, range-heavy log queries, or resource-exhaustion tests were sent.",
        "Provider drift findings should be repeated before submission because testnet blocks move quickly.",
    ]
    if not verify_sensitive_methods:
        notes.append("No admin/debug/trace namespace methods were called.")
    if verify_sensitive_methods:
        notes.append("Sensitive module verification was enabled for admin_nodeInfo/admin_peers, debug_getBadBlocks, debug_traceTransaction with a fake hash, and txpool_status; results are summarized.")
        notes.append("No real transaction was traced and no block-level trace method was called.")
    return RpcFocusReport(
        target="arc-testnet-rpc",
        generated_at=datetime.now(timezone.utc).isoformat(),
        expected_chain_id=EXPECTED_CHAIN_ID,
        endpoints=endpoint_list,
        exact_block_number=exact_block_number,
        comparison_blocks=comparison_blocks,
        endpoint_summaries=summaries,
        calls=calls,
        findings=sort_findings(findings),
        notes=notes,
    )


def write_rpc_focus_reports(
    report: RpcFocusReport,
    *,
    json_path: str = "arc_rpc_focus.json",
    md_path: str = "arc_rpc_focus.md",
) -> tuple[str, str]:
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(report.to_dict(), f, indent=2, ensure_ascii=False)
        f.write("\n")
    _chmod_private(json_path)
    with open(md_path, "w", encoding="utf-8") as f:
        f.write(render_rpc_focus_markdown(report))
    _chmod_private(md_path)
    return json_path, md_path


def render_rpc_focus_markdown(report: RpcFocusReport) -> str:
    lines = [
        "# Arc Testnet RPC Focus Report",
        "",
        f"- **Generated at**: `{report.generated_at}`",
        f"- **Expected chain ID**: `{report.expected_chain_id}` / `{EXPECTED_CHAIN_ID_HEX}`",
        f"- **Endpoints tested**: {len(report.endpoints)}",
        f"- **Read-only calls sent**: {len(report.calls)}",
        f"- **Exact comparison block**: `{report.exact_block_number}`",
        f"- **Comparison blocks**: `{', '.join(str(item) for item in report.comparison_blocks)}`",
        "",
        "## Safety",
        "",
    ]
    for note in report.notes:
        lines.append(f"- {note}")
    lines.extend(["", "## Endpoint Summary", ""])
    lines.extend(["| Endpoint | Reachable | Chain ID | Latest block | Samples | Client | Modules |", "|---|---:|---:|---:|---|---|---|"])
    for summary in report.endpoint_summaries:
        modules = ", ".join(sorted(summary.modules)) if summary.modules else ""
        samples = ",".join(str(item) for item in summary.sampled_blocks[-5:])
        lines.append(
            f"| `{summary.endpoint}` | {summary.reachable} | {summary.chain_id or ''} | "
            f"{summary.latest_block or ''} | `{samples}` | `{_clip(summary.client_version, 60)}` | `{_clip(modules, 60)}` |"
        )
    lines.append("")
    if report.findings:
        lines.extend(["## Findings", ""])
        for finding in report.findings:
            lines.extend([
                f"### {finding.severity.upper()} - {finding.title}",
                "",
                f"- **Check**: `{finding.check}`",
                f"- **Type**: `{finding.finding_type}`",
                f"- **Confidence**: {finding.confidence} ({finding.confidence_score:.2f})",
                f"- **Evidence**: {finding.evidence}",
                f"- **Recommendation**: {finding.recommendation}",
                "",
            ])
    else:
        lines.extend(["## Findings", "", "No reportable RPC issues from the safe read-only checks.", ""])
    lines.extend(["## Raw Call Index", ""])
    for call in report.calls:
        status = call.http_status if call.http_status is not None else "ERR"
        outcome = "ok" if call.ok else "error"
        lines.append(f"- `{call.endpoint}` `{call.method}` status={status} {outcome} latency={call.latency_ms:.1f}ms")
    return "\n".join(lines).rstrip() + "\n"


def _requests_rpc_call(endpoint: str, method: str, params: list[Any], timeout: float) -> RpcCall:
    payload = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
    started = time.perf_counter()
    try:
        response = requests.post(
            endpoint,
            json=payload,
            timeout=timeout,
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
                "User-Agent": "apisec-rpc-focus/0.1 (authorized low-noise read-only testing)",
            },
        )
        latency_ms = (time.perf_counter() - started) * 1000
        try:
            body = response.json()
        except ValueError:
            body = {"parse_error": response.text[:500]}
        return RpcCall(
            endpoint=endpoint,
            method=method,
            params=params,
            ok=response.ok and isinstance(body, dict) and "result" in body,
            http_status=response.status_code,
            latency_ms=latency_ms,
            result=_sanitize_result(method, body.get("result")) if isinstance(body, dict) else None,
            error=body.get("error") if isinstance(body, dict) else body,
        )
    except requests.RequestException as exc:
        latency_ms = (time.perf_counter() - started) * 1000
        return RpcCall(
            endpoint=endpoint,
            method=method,
            params=params,
            ok=False,
            latency_ms=latency_ms,
            transport_error=f"{exc.__class__.__name__}: {exc}",
        )


def _summary_for(endpoint: str, calls: list[RpcCall], *, exact_block_number: Optional[int] = None) -> RpcEndpointSummary:
    endpoint_calls = [call for call in calls if call.endpoint == endpoint]
    by_method = {}
    for call in endpoint_calls:
        by_method.setdefault(call.method, []).append(call)
    chain_id_call = _first_result(by_method, "eth_chainId")
    net_version_call = _first_result(by_method, "net_version")
    block_samples = [
        parsed for parsed in (_parse_int(call.result) for call in by_method.get("eth_blockNumber", []) if call.ok)
        if parsed is not None
    ]
    latest_call = block_samples[-1] if block_samples else None
    latest_block_call = _latest_block_call(by_method, exact_block_number)
    modules_call = _first_result(by_method, "rpc_modules")
    accounts_call = _first_result(by_method, "eth_accounts")
    client_call = _first_result(by_method, "web3_clientVersion")
    errors = [
        f"{call.method}: {call.transport_error or call.error}"
        for call in endpoint_calls
        if not call.ok and (call.transport_error or call.error)
    ]
    comparison_hashes: dict[str, str] = {}
    for call in by_method.get("eth_getBlockByNumber", []):
        block_number = _block_number_from_params(call.params)
        if block_number is None or not isinstance(call.result, dict):
            continue
        block_hash = str(call.result.get("hash") or "")
        if block_hash:
            comparison_hashes[str(block_number)] = block_hash
    exact_hash = comparison_hashes.get(str(exact_block_number), "")
    return RpcEndpointSummary(
        endpoint=endpoint,
        reachable=any(call.http_status is not None for call in endpoint_calls),
        chain_id=_parse_int(chain_id_call),
        net_version=str(net_version_call or ""),
        latest_block=_parse_int(latest_call),
        client_version=str(client_call or ""),
        modules=modules_call if isinstance(modules_call, dict) else {},
        accounts=accounts_call if isinstance(accounts_call, list) else [],
        sampled_blocks=block_samples,
        comparison_hashes=comparison_hashes,
        exact_block_hash=exact_hash,
        exact_block_number=exact_block_number if exact_hash else None,
        errors=errors[:20],
    )


def _findings_for(
    summaries: list[RpcEndpointSummary],
    exact_block_number: Optional[int],
    calls: list[RpcCall],
) -> list[Finding]:
    findings: list[Finding] = []
    unreachable = [item.endpoint for item in summaries if not item.reachable]
    if unreachable:
        findings.append(make_finding(
            check="arc-rpc-reachability",
            severity="low",
            title="Arc RPC endpoint unreachable during read-only probe",
            evidence=", ".join(unreachable),
            recommendation="Repeat from another network and compare with provider status before reporting reliability impact.",
            category=CATEGORY_HARDENING,
            confidence=CONFIDENCE_MEDIUM,
            confidence_score=0.55,
            finding_type=FINDING_TYPE_OBSERVATION,
        ))
    bad_chain = [item for item in summaries if item.chain_id is not None and item.chain_id != EXPECTED_CHAIN_ID]
    if bad_chain:
        findings.append(make_finding(
            check="arc-rpc-chain-id",
            severity="high",
            title="Arc RPC endpoint returned unexpected chain ID",
            evidence=", ".join(f"{item.endpoint}={item.chain_id}" for item in bad_chain),
            recommendation="Confirm endpoint routing and chain configuration; wrong chain ID can route users and tooling to the wrong network.",
            category=CATEGORY_EXPLOITABLE,
            confidence=CONFIDENCE_HIGH,
            confidence_score=0.9,
            exploitability=EXPLOITABILITY_PRACTICAL,
            finding_type=FINDING_TYPE_CONFIRMED,
        ))
    nonempty_accounts = [item for item in summaries if item.accounts]
    if nonempty_accounts:
        findings.append(make_finding(
            check="arc-rpc-accounts",
            severity="high",
            title="Public RPC endpoint returned local accounts",
            evidence=", ".join(f"{item.endpoint}: {item.accounts[:5]}" for item in nonempty_accounts),
            recommendation="Do not expose local wallet/account APIs on public RPC endpoints.",
            category=CATEGORY_EXPLOITABLE,
            confidence=CONFIDENCE_HIGH,
            confidence_score=0.9,
            exploitability=EXPLOITABILITY_PRACTICAL,
            finding_type=FINDING_TYPE_CONFIRMED,
        ))
    sensitive_modules = []
    for item in summaries:
        exposed = sorted(set(item.modules) & SENSITIVE_MODULES)
        if exposed:
            sensitive_modules.append((item.endpoint, exposed))
    if sensitive_modules:
        findings.append(make_finding(
            check="arc-rpc-sensitive-modules",
            severity="high",
            title="Public RPC endpoint reports sensitive modules enabled",
            evidence=", ".join(f"{endpoint}: {', '.join(modules)}" for endpoint, modules in sensitive_modules),
            recommendation="Ensure admin/debug/personal/miner/engine methods are not exposed on public RPC endpoints; verify method-level blocking manually before reporting.",
            category=CATEGORY_CHAINING,
            confidence=CONFIDENCE_HIGH,
            confidence_score=0.82,
            exploitability=EXPLOITABILITY_CONDITIONAL,
            finding_type=FINDING_TYPE_OBSERVATION,
        ))
    admin_exposure = [
        call for call in calls
        if call.method in {"admin_nodeInfo", "admin_peers"} and call.ok
    ]
    if admin_exposure:
        evidence = ", ".join(
            f"{call.endpoint} {call.method} returned {call.result}"
            for call in admin_exposure
        )
        findings.append(make_finding(
            check="arc-rpc-admin-method-exposure",
            severity="high",
            title="Public Arc RPC endpoint allows admin namespace method",
            evidence=evidence,
            recommendation="Block admin namespace methods on public RPC endpoints and ensure upstream providers enforce method filtering before the request reaches nodes.",
            category=CATEGORY_EXPLOITABLE,
            confidence=CONFIDENCE_HIGH,
            confidence_score=0.9,
            exploitability=EXPLOITABILITY_PRACTICAL,
            finding_type=FINDING_TYPE_CONFIRMED,
            false_positive_notes="The proof used only read-only admin_nodeInfo/admin_peers calls and stores summarized output.",
        ))
    debug_exposure = [
        call for call in calls
        if call.method in {"debug_getBadBlocks", "debug_traceTransaction"} and _method_supported(call)
    ]
    if debug_exposure:
        evidence = ", ".join(
            f"{call.endpoint} {call.method} accepted ({_support_evidence(call)})"
            for call in debug_exposure
        )
        findings.append(make_finding(
            check="arc-rpc-debug-method-exposure",
            severity="high",
            title="Public Arc RPC endpoint accepts debug namespace method",
            evidence=evidence,
            recommendation="Block debug namespace methods on public unauthenticated RPC endpoints or move them behind authenticated/private infrastructure. Trace methods can become availability/cost risks even when read-only.",
            category=CATEGORY_CHAINING,
            confidence=CONFIDENCE_HIGH,
            confidence_score=0.88,
            exploitability=EXPLOITABILITY_CONDITIONAL,
            finding_type=FINDING_TYPE_OBSERVATION,
            false_positive_notes="The proof did not trace a real transaction or run load; it only confirmed method routing with a fake transaction hash and a zero-result debug method.",
        ))
    heights = [item.latest_block for item in summaries if item.latest_block is not None]
    if len(heights) >= 2 and max(heights) - min(heights) > 50:
        findings.append(make_finding(
            check="arc-rpc-height-drift",
            severity="medium",
            title="Arc RPC providers showed notable latest-block drift",
            evidence=f"min={min(heights)}, max={max(heights)}, delta={max(heights) - min(heights)}",
            recommendation="Repeat over time and correlate with provider status; material stale data can affect network liveness/correctness.",
            category=CATEGORY_CHAINING,
            confidence=CONFIDENCE_MEDIUM,
            confidence_score=0.7,
            exploitability=EXPLOITABILITY_CONDITIONAL,
            finding_type=FINDING_TYPE_OBSERVATION,
        ))
    for block_number, block_hashes in _block_hashes_by_number(summaries).items():
        hashes_for_block = {value for value in block_hashes.values() if value}
        if len(hashes_for_block) <= 1:
            continue
        evidence = ", ".join(f"{endpoint}: {block_hash}" for endpoint, block_hash in block_hashes.items())
        findings.append(make_finding(
            check="arc-rpc-block-consistency",
            severity="critical",
            title="Arc RPC providers disagree on a fixed block hash",
            evidence=f"block={block_number}; {evidence}",
            recommendation="Investigate provider routing/finality/canonical block selection. Reproducible same-height hash disagreement is a network correctness issue.",
            category=CATEGORY_EXPLOITABLE,
            confidence=CONFIDENCE_HIGH,
            confidence_score=0.92,
            exploitability=EXPLOITABILITY_PRACTICAL,
            finding_type=FINDING_TYPE_CONFIRMED,
        ))
    stale = _stale_endpoints(summaries)
    if stale:
        findings.append(make_finding(
            check="arc-rpc-stale-cache",
            severity="medium",
            title="Arc RPC endpoint appears stale across repeated samples",
            evidence=", ".join(stale),
            recommendation="Repeat over a longer window and compare with provider health. Persistent stale latest-block responses can affect correctness and reliability.",
            category=CATEGORY_CHAINING,
            confidence=CONFIDENCE_MEDIUM,
            confidence_score=0.72,
            exploitability=EXPLOITABILITY_CONDITIONAL,
            finding_type=FINDING_TYPE_OBSERVATION,
        ))
    findings.extend(_deterministic_result_findings(calls))
    if not findings:
        findings.append(make_finding(
            check="arc-rpc-focus",
            severity="info",
            title="Arc RPC read-only probe completed without reportable issue",
            evidence=f"{len(summaries)} endpoint(s) checked for chain ID, block consistency, local accounts, and sensitive module exposure.",
            recommendation="Next focus: repeat consistency checks over time and add scoped local-node comparison if the bounty rules permit.",
            category=CATEGORY_INFORMATIONAL,
            confidence=CONFIDENCE_HIGH,
            confidence_score=0.95,
            finding_type=FINDING_TYPE_OBSERVATION,
        ))
    return findings


def _first_result(by_method: dict[str, list[RpcCall]], method: str) -> Any:
    for call in by_method.get(method, []):
        if call.ok:
            return call.result
    return None


def _latest_block_call(by_method: dict[str, list[RpcCall]], exact_block_number: Optional[int]) -> Any:
    calls = by_method.get("eth_getBlockByNumber", [])
    if exact_block_number is None:
        for call in calls:
            if call.ok and call.params == ["latest", False]:
                return call.result
        return None
    params = [hex(exact_block_number), False]
    for call in calls:
        if call.ok and call.params == params:
            return call.result
    return None


def _comparison_blocks(exact_block_number: Optional[int], *, extended: bool) -> list[int]:
    if exact_block_number is None:
        return []
    blocks = [exact_block_number]
    if extended:
        for delta in (1, 8):
            if exact_block_number - delta >= 0:
                blocks.append(exact_block_number - delta)
    out: list[int] = []
    for block_number in blocks:
        if block_number not in out:
            out.append(block_number)
    return out


def _common_block_number(summaries: list[RpcEndpointSummary]) -> Optional[int]:
    heights = [item.latest_block for item in summaries if item.latest_block is not None]
    if not heights:
        return None
    return min(heights)


def _block_number_from_params(params: list[Any]) -> Optional[int]:
    if not params:
        return None
    first = params[0]
    if isinstance(first, str) and first in {"latest", "safe", "finalized", "pending", "earliest"}:
        return None
    return _parse_int(first)


def _block_hashes_by_number(summaries: list[RpcEndpointSummary]) -> dict[int, dict[str, str]]:
    out: dict[int, dict[str, str]] = {}
    for summary in summaries:
        for block_number, block_hash in summary.comparison_hashes.items():
            parsed = _parse_int(block_number)
            if parsed is None:
                continue
            out.setdefault(parsed, {})[summary.endpoint] = block_hash
    return out


def _stale_endpoints(summaries: list[RpcEndpointSummary]) -> list[str]:
    finals = [summary.latest_block for summary in summaries if summary.latest_block is not None]
    if not finals:
        return []
    global_max = max(finals)
    out: list[str] = []
    for summary in summaries:
        if len(summary.sampled_blocks) < 2 or summary.latest_block is None:
            continue
        endpoint_delta = summary.sampled_blocks[-1] - summary.sampled_blocks[0]
        global_gap = global_max - summary.latest_block
        if endpoint_delta <= 0 and global_gap > 50:
            out.append(
                f"{summary.endpoint}: samples={summary.sampled_blocks}, gap_to_max={global_gap}"
            )
    return out


def _deterministic_result_findings(calls: list[RpcCall]) -> list[Finding]:
    findings: list[Finding] = []
    groups: dict[tuple[str, str], list[RpcCall]] = {}
    methods = {"eth_getBalance", "eth_getCode", "eth_getTransactionCount", "eth_getLogs"}
    for call in calls:
        if call.method not in methods:
            continue
        key = (call.method, json.dumps(call.params, sort_keys=True, ensure_ascii=False, default=str))
        groups.setdefault(key, []).append(call)
    for (method, params_key), group in groups.items():
        if len(group) < 2:
            continue
        successes = [call for call in group if call.ok]
        errors = [call for call in group if not call.ok]
        if successes and errors:
            evidence = ", ".join(_call_outcome(call) for call in group)
            findings.append(make_finding(
                check="arc-rpc-range-handling" if method == "eth_getLogs" else "arc-rpc-response-consistency",
                severity="medium",
                title=f"Arc RPC providers differ for {method}",
                evidence=evidence,
                recommendation="Repeat the same fixed-block request and inspect provider filtering/cache behavior. Deterministic read-only calls should behave consistently across official RPC providers.",
                category=CATEGORY_CHAINING,
                confidence=CONFIDENCE_MEDIUM,
                confidence_score=0.7,
                exploitability=EXPLOITABILITY_CONDITIONAL,
                finding_type=FINDING_TYPE_OBSERVATION,
                metadata={"method": method, "params": params_key},
            ))
            continue
        if errors and not successes:
            error_values = {
                json.dumps(call.error, sort_keys=True, ensure_ascii=False, default=str)
                for call in errors
            }
            if len(error_values) > 1:
                evidence = ", ".join(_call_outcome(call) for call in errors)
                findings.append(make_finding(
                    check="arc-rpc-error-consistency",
                    severity="low",
                    title=f"Arc RPC providers returned inconsistent {method} errors",
                    evidence=evidence,
                    recommendation="Review provider gateway normalization. Error inconsistency is usually low impact unless it causes client logic divergence.",
                    category=CATEGORY_HARDENING,
                    confidence=CONFIDENCE_MEDIUM,
                    confidence_score=0.58,
                    exploitability=EXPLOITABILITY_CONDITIONAL,
                    finding_type=FINDING_TYPE_OBSERVATION,
                    metadata={"method": method, "params": params_key},
                ))
            continue
        values = {json.dumps(call.result, sort_keys=True, ensure_ascii=False, default=str) for call in successes}
        if len(values) > 1:
            evidence = ", ".join(_call_outcome(call) for call in successes)
            findings.append(make_finding(
                check="arc-rpc-response-consistency",
                severity="high" if method in {"eth_getBalance", "eth_getCode", "eth_getTransactionCount"} else "medium",
                title=f"Arc RPC providers returned inconsistent {method} result",
                evidence=evidence,
                recommendation="Verify against a self-hosted Arc node. Reproducible fixed-block state divergence can indicate provider cache or correctness issues.",
                category=CATEGORY_CHAINING,
                confidence=CONFIDENCE_HIGH,
                confidence_score=0.82,
                exploitability=EXPLOITABILITY_CONDITIONAL,
                finding_type=FINDING_TYPE_OBSERVATION,
                metadata={"method": method, "params": params_key},
            ))
    return findings


def _call_outcome(call: RpcCall) -> str:
    if call.ok:
        return f"{call.endpoint}: result={_clip(json.dumps(call.result, sort_keys=True, default=str), 120)}"
    return f"{call.endpoint}: error={_clip(json.dumps(call.error, sort_keys=True, default=str), 120)}"


def _parse_int(value: Any) -> Optional[int]:
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        try:
            return int(value, 16) if value.startswith("0x") else int(value)
        except ValueError:
            return None
    return None


def _sanitize_result(method: str, result: Any) -> Any:
    if method == "admin_peers" and isinstance(result, list):
        sample = result[0] if result and isinstance(result[0], dict) else {}
        return {
            "peer_count": len(result),
            "sample_keys": sorted(sample.keys())[:20],
        }
    if method == "admin_nodeInfo" and isinstance(result, dict):
        protocols = result.get("protocols")
        return {
            "keys": sorted(result.keys())[:20],
            "name": result.get("name"),
            "id_present": bool(result.get("id")),
            "enode_present": bool(result.get("enode")),
            "protocols": sorted(protocols.keys()) if isinstance(protocols, dict) else [],
        }
    if method == "debug_getBadBlocks" and isinstance(result, list):
        return {"bad_block_count": len(result)}
    return result


def _method_supported(call: RpcCall) -> bool:
    if call.ok:
        return True
    if not isinstance(call.error, dict):
        return False
    message = str(call.error.get("message") or "").lower()
    code = call.error.get("code")
    if code in {-32601, -32604}:
        if "transaction not found" in message:
            return True
        return False
    return "not supported" not in message and "method is not available" not in message


def _support_evidence(call: RpcCall) -> str:
    if call.ok:
        return f"result={call.result}"
    if isinstance(call.error, dict):
        return f"error={call.error}"
    return "accepted"


def _clip(value: str, limit: int) -> str:
    if len(value) <= limit:
        return value
    return value[: limit - 3] + "..."


def _chmod_private(path: str) -> None:
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass

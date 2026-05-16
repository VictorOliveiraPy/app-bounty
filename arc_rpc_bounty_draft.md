# Draft - Arc Testnet Public RPC Debug Namespace Exposure

Status: draft, not submitted
Generated: 2026-05-15

## Summary

Two public unauthenticated Arc Testnet RPC endpoints report sensitive RPC modules
and accept selected `debug_*` namespace methods:

- `https://rpc.quicknode.testnet.arc.network`
- `https://rpc.testnet.arc.network`

The proof used only read-only JSON-RPC calls. No real transaction was traced, no
block-level trace method was called, no transaction was submitted, and no load or
range-heavy test was performed.

## Potential Impact

Publicly exposed debug/trace methods can become an availability or cost risk if
callers are able to invoke expensive tracing on real transactions or blocks.
Even if some methods are filtered, the current gateway behavior shows that the
debug namespace is at least partially reachable from the public unauthenticated
RPC endpoint.

This may affect Arc testnet reliability/liveness if public callers can force
node/provider work through debug tracing at scale. Additional confirmation
should be coordinated with the program before testing any real transaction or
block trace.

## Evidence

The scanner ran:

```bash
python -m apisec rpc arc-testnet \
  --yes \
  --extended \
  --samples 3 \
  --sample-interval 2 \
  --verify-sensitive-methods \
  --timeout 10 \
  --json-out arc_rpc_focus_extended.json \
  --md-out arc_rpc_focus_extended.md
```

The report is saved in:

- `arc_rpc_focus_extended.json`
- `arc_rpc_focus_extended.md`

### rpc_modules

`rpc_modules` reports `admin` and `debug` on:

- `https://rpc.quicknode.testnet.arc.network`
- `https://rpc.testnet.arc.network`

Observed module list includes:

```text
admin, debug, eth, net, rpc, trace, txpool, web3
```

### debug_getBadBlocks

Both endpoints accepted `debug_getBadBlocks` and returned HTTP 200:

```text
https://rpc.quicknode.testnet.arc.network debug_getBadBlocks -> result {"bad_block_count": 0}
https://rpc.testnet.arc.network debug_getBadBlocks -> result {"bad_block_count": 0}
```

### debug_traceTransaction

Both endpoints accepted `debug_traceTransaction` routing with a fake all-zero
transaction hash and returned `transaction not found` rather than `method not
supported`:

```text
https://rpc.quicknode.testnet.arc.network debug_traceTransaction
error {"code": -32001, "message": "transaction not found"}

https://rpc.testnet.arc.network debug_traceTransaction
error {"code": -32001, "message": "transaction not found"}
```

This indicates the tracing method is reachable and processed far enough to look
up the supplied transaction hash.

## Controls That Did Work

The following admin/txpool methods were blocked:

```text
admin_nodeInfo -> this request method is not supported
admin_peers    -> this request method is not supported
txpool_status  -> this request method is not supported
```

`eth_accounts` returned an empty list on all endpoints.

All endpoints returned the expected Arc testnet chain ID:

```text
5042002 / 0x4cef52
```

The exact same comparison block hash matched across all four providers for the
sampled block, so no same-height canonical block disagreement was observed.

## Additional Correctness Checks

The extended run compared fixed-block data across providers:

- comparison blocks: `42421089`, `42421088`, `42421081`
- same hashes returned by all four providers for the sampled fixed blocks
- same `eth_getBalance`, `eth_getCode`, `eth_getTransactionCount`,
  `eth_feeHistory`, and one-block `eth_getLogs` results for the zero address at
  fixed block `42421089`

No fixed-block state/hash disagreement was observed in this run.

## Secondary Observation: Provider Height Drift

During the extended run, latest block heights differed by 87 blocks:

```text
rpc.blockdaemon.testnet.arc.network: 42421089
rpc.drpc.testnet.arc.network:        42421162
rpc.quicknode.testnet.arc.network:   42421168
rpc.testnet.arc.network:             42421176
```

Because Arc testnet blocks move quickly, this should be repeated over time
before reporting as a separate liveness/correctness issue.

## Low-Severity Error Normalization Difference

Malformed address handling differed for `eth_getBalance("0x1", fixed_block)`:

```text
dRPC:       HTTP 400, code -32601, Go unmarshal odd-length address message
QuickNode:  HTTP 200, code -32602, Invalid params
Blockdaemon: HTTP 200, code -32602, Invalid params
Primary:    HTTP 200, code -32602, Invalid params
```

This is probably low impact by itself, but it confirms provider/gateway response
normalization differs.

## Recommended Fix

- Remove `debug`, `admin`, `trace`, and `txpool` namespaces from public
  unauthenticated RPC gateways unless explicitly intended.
- If trace/debug functionality is required, place it behind authenticated,
  rate-limited, private infrastructure.
- Ensure upstream provider method filters reject debug methods before any node
  lookup or tracing path is reached.
- Add regression tests for:
  - `rpc_modules`
  - `debug_getBadBlocks`
  - `debug_traceTransaction`
  - `debug_traceBlockByNumber`
  - `admin_nodeInfo`
  - `admin_peers`
  - `txpool_status`

## Suggested Severity

High observation / potential availability risk.

This should not be submitted as confirmed DoS/RCE. It is a confirmed public
debug namespace exposure with a safe proof that trace routing is reachable.
Program guidance is needed before testing real transaction tracing or
block-level tracing impact.

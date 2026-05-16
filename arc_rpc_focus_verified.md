# Arc Testnet RPC Focus Report

- **Generated at**: `2026-05-16T00:46:26.471621+00:00`
- **Expected chain ID**: `5042002` / `0x4cef52`
- **Endpoints tested**: 4
- **Read-only calls sent**: 50
- **Exact comparison block**: `42420134`

## Safety

- Only read-only JSON-RPC methods were called.
- No transactions, range-heavy log queries, or resource-exhaustion tests were sent.
- Provider drift findings should be repeated before submission because testnet blocks move quickly.
- Sensitive module verification was enabled for admin_nodeInfo/admin_peers, debug_getBadBlocks, debug_traceTransaction with a fake hash, and txpool_status; results are summarized.
- No real transaction was traced and no block-level trace method was called.

## Endpoint Summary

| Endpoint | Reachable | Chain ID | Latest block | Client | Modules |
|---|---:|---:|---:|---|---|
| `https://rpc.drpc.testnet.arc.network` | True | 5042002 | 42420384 | `Geth/v10.0.0/drpc` | `` |
| `https://rpc.quicknode.testnet.arc.network` | True | 5042002 | 42420394 | `reth/v1.11.3-2b7bd5e/x86_64-unknown-linux-gnu` | `admin, debug, eth, net, rpc, trace, txpool, web3` |
| `https://rpc.blockdaemon.testnet.arc.network` | True | 5042002 | 42420134 | `reth/v1.11.3-2b7bd5e/x86_64-unknown-linux-gnu` | `` |
| `https://rpc.testnet.arc.network` | True | 5042002 | 42420420 | `reth/v1.11.3-2b7bd5e/x86_64-unknown-linux-gnu` | `admin, debug, eth, net, rpc, trace, txpool, web3` |

## Findings

### HIGH - Public Arc RPC endpoint accepts debug namespace method

- **Check**: `arc-rpc-debug-method-exposure`
- **Type**: `observation`
- **Confidence**: high (0.88)
- **Evidence**: https://rpc.quicknode.testnet.arc.network debug_getBadBlocks accepted (result={'bad_block_count': 0}), https://rpc.quicknode.testnet.arc.network debug_traceTransaction accepted (error={'code': -32001, 'message': 'transaction not found'}), https://rpc.testnet.arc.network debug_getBadBlocks accepted (result={'bad_block_count': 0}), https://rpc.testnet.arc.network debug_traceTransaction accepted (error={'code': -32001, 'message': 'transaction not found'})
- **Recommendation**: Block debug namespace methods on public unauthenticated RPC endpoints or move them behind authenticated/private infrastructure. Trace methods can become availability/cost risks even when read-only.

### HIGH - Public RPC endpoint reports sensitive modules enabled

- **Check**: `arc-rpc-sensitive-modules`
- **Type**: `observation`
- **Confidence**: high (0.82)
- **Evidence**: https://rpc.quicknode.testnet.arc.network: admin, debug, https://rpc.testnet.arc.network: admin, debug
- **Recommendation**: Ensure admin/debug/personal/miner/engine methods are not exposed on public RPC endpoints; verify method-level blocking manually before reporting.

### MEDIUM - Arc RPC providers showed notable latest-block drift

- **Check**: `arc-rpc-height-drift`
- **Type**: `observation`
- **Confidence**: medium (0.70)
- **Evidence**: min=42420134, max=42420420, delta=286
- **Recommendation**: Repeat over time and correlate with provider status; material stale data can affect network liveness/correctness.

## Raw Call Index

- `https://rpc.drpc.testnet.arc.network` `web3_clientVersion` status=200 ok latency=273.1ms
- `https://rpc.drpc.testnet.arc.network` `eth_chainId` status=200 ok latency=273.1ms
- `https://rpc.drpc.testnet.arc.network` `net_version` status=200 ok latency=280.3ms
- `https://rpc.drpc.testnet.arc.network` `eth_blockNumber` status=200 ok latency=239.2ms
- `https://rpc.drpc.testnet.arc.network` `eth_getBlockByNumber` status=200 ok latency=368.8ms
- `https://rpc.drpc.testnet.arc.network` `eth_syncing` status=200 ok latency=236.7ms
- `https://rpc.drpc.testnet.arc.network` `eth_gasPrice` status=200 ok latency=376.6ms
- `https://rpc.drpc.testnet.arc.network` `eth_accounts` status=200 ok latency=243.7ms
- `https://rpc.drpc.testnet.arc.network` `rpc_modules` status=400 error latency=275.9ms
- `https://rpc.quicknode.testnet.arc.network` `web3_clientVersion` status=200 ok latency=559.6ms
- `https://rpc.quicknode.testnet.arc.network` `eth_chainId` status=200 ok latency=499.4ms
- `https://rpc.quicknode.testnet.arc.network` `net_version` status=200 ok latency=589.7ms
- `https://rpc.quicknode.testnet.arc.network` `eth_blockNumber` status=200 ok latency=989.5ms
- `https://rpc.quicknode.testnet.arc.network` `eth_getBlockByNumber` status=200 ok latency=493.2ms
- `https://rpc.quicknode.testnet.arc.network` `eth_syncing` status=200 ok latency=520.3ms
- `https://rpc.quicknode.testnet.arc.network` `eth_gasPrice` status=200 ok latency=536.0ms
- `https://rpc.quicknode.testnet.arc.network` `eth_accounts` status=200 ok latency=551.6ms
- `https://rpc.quicknode.testnet.arc.network` `rpc_modules` status=200 ok latency=503.4ms
- `https://rpc.blockdaemon.testnet.arc.network` `web3_clientVersion` status=200 ok latency=743.9ms
- `https://rpc.blockdaemon.testnet.arc.network` `eth_chainId` status=200 ok latency=711.3ms
- `https://rpc.blockdaemon.testnet.arc.network` `net_version` status=200 ok latency=699.8ms
- `https://rpc.blockdaemon.testnet.arc.network` `eth_blockNumber` status=200 ok latency=726.6ms
- `https://rpc.blockdaemon.testnet.arc.network` `eth_getBlockByNumber` status=200 ok latency=715.7ms
- `https://rpc.blockdaemon.testnet.arc.network` `eth_syncing` status=200 ok latency=714.3ms
- `https://rpc.blockdaemon.testnet.arc.network` `eth_gasPrice` status=200 ok latency=729.1ms
- `https://rpc.blockdaemon.testnet.arc.network` `eth_accounts` status=200 ok latency=718.9ms
- `https://rpc.blockdaemon.testnet.arc.network` `rpc_modules` status=403 error latency=758.2ms
- `https://rpc.testnet.arc.network` `web3_clientVersion` status=200 ok latency=598.6ms
- `https://rpc.testnet.arc.network` `eth_chainId` status=200 ok latency=490.0ms
- `https://rpc.testnet.arc.network` `net_version` status=200 ok latency=489.0ms
- `https://rpc.testnet.arc.network` `eth_blockNumber` status=200 ok latency=495.2ms
- `https://rpc.testnet.arc.network` `eth_getBlockByNumber` status=200 ok latency=539.4ms
- `https://rpc.testnet.arc.network` `eth_syncing` status=200 ok latency=535.3ms
- `https://rpc.testnet.arc.network` `eth_gasPrice` status=200 ok latency=499.8ms
- `https://rpc.testnet.arc.network` `eth_accounts` status=200 ok latency=503.5ms
- `https://rpc.testnet.arc.network` `rpc_modules` status=200 ok latency=529.0ms
- `https://rpc.drpc.testnet.arc.network` `eth_getBlockByNumber` status=200 ok latency=391.1ms
- `https://rpc.quicknode.testnet.arc.network` `eth_getBlockByNumber` status=200 ok latency=541.7ms
- `https://rpc.blockdaemon.testnet.arc.network` `eth_getBlockByNumber` status=200 ok latency=750.6ms
- `https://rpc.testnet.arc.network` `eth_getBlockByNumber` status=200 ok latency=494.9ms
- `https://rpc.quicknode.testnet.arc.network` `admin_nodeInfo` status=400 error latency=495.1ms
- `https://rpc.quicknode.testnet.arc.network` `admin_peers` status=400 error latency=501.5ms
- `https://rpc.quicknode.testnet.arc.network` `debug_getBadBlocks` status=200 ok latency=525.1ms
- `https://rpc.quicknode.testnet.arc.network` `debug_traceTransaction` status=200 error latency=501.3ms
- `https://rpc.quicknode.testnet.arc.network` `txpool_status` status=400 error latency=544.2ms
- `https://rpc.testnet.arc.network` `admin_nodeInfo` status=400 error latency=492.9ms
- `https://rpc.testnet.arc.network` `admin_peers` status=400 error latency=498.4ms
- `https://rpc.testnet.arc.network` `debug_getBadBlocks` status=200 ok latency=499.4ms
- `https://rpc.testnet.arc.network` `debug_traceTransaction` status=200 error latency=511.4ms
- `https://rpc.testnet.arc.network` `txpool_status` status=400 error latency=495.6ms

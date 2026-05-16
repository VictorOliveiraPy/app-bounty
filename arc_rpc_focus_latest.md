# Arc Testnet RPC Focus Report

- **Generated at**: `2026-05-16T00:57:36.833851+00:00`
- **Expected chain ID**: `5042002` / `0x4cef52`
- **Endpoints tested**: 4
- **Read-only calls sent**: 90
- **Exact comparison block**: `42421628`
- **Comparison blocks**: `42421628, 42421627, 42421620`

## Safety

- Only read-only JSON-RPC methods were called.
- No transactions, range-heavy log queries, or resource-exhaustion tests were sent.
- Provider drift findings should be repeated before submission because testnet blocks move quickly.
- Sensitive module verification was enabled for admin_nodeInfo/admin_peers, debug_getBadBlocks, debug_traceTransaction with a fake hash, and txpool_status; results are summarized.
- No real transaction was traced and no block-level trace method was called.

## Endpoint Summary

| Endpoint | Reachable | Chain ID | Latest block | Samples | Client | Modules |
|---|---:|---:|---:|---|---|---|
| `https://rpc.drpc.testnet.arc.network` | True | 5042002 | 42421628 | `42421514,42421611,42421628` | `Geth/v10.0.0/drpc` | `` |
| `https://rpc.quicknode.testnet.arc.network` | True | 5042002 | 42421630 | `42421533,42421615,42421630` | `reth/v1.11.3-2b7bd5e/x86_64-unknown-linux-gnu` | `admin, debug, eth, net, rpc, trace, txpool, web3` |
| `https://rpc.blockdaemon.testnet.arc.network` | True | 5042002 | 42421633 | `42421557,42421619,42421633` | `reth/v1.11.3-2b7bd5e/x86_64-unknown-linux-gnu` | `` |
| `https://rpc.testnet.arc.network` | True | 5042002 | 42421634 | `42421585,42421622,42421634` | `reth/v1.11.3-2b7bd5e/x86_64-unknown-linux-gnu` | `admin, debug, eth, net, rpc, trace, txpool, web3` |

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

### LOW - Arc RPC providers returned inconsistent eth_getBalance errors

- **Check**: `arc-rpc-error-consistency`
- **Type**: `observation`
- **Confidence**: medium (0.58)
- **Evidence**: https://rpc.drpc.testnet.arc.network: error={"code": -32601, "message": "json: cannot unmarshal hex string of odd length into Go value of type common.Address"}, https://rpc.quicknode.testnet.arc.network: error={"code": -32602, "data": "odd number of digits at line 1 column 5", "message": "Invalid params"}, https://rpc.blockdaemon.testnet.arc.network: error={"code": -32602, "data": "odd number of digits at line 1 column 5", "message": "Invalid params"}, https://rpc.testnet.arc.network: error={"code": -32602, "data": "odd number of digits at line 1 column 5", "message": "Invalid params"}
- **Recommendation**: Review provider gateway normalization. Error inconsistency is usually low impact unless it causes client logic divergence.

## Raw Call Index

- `https://rpc.drpc.testnet.arc.network` `web3_clientVersion` status=200 ok latency=737.9ms
- `https://rpc.drpc.testnet.arc.network` `eth_chainId` status=200 ok latency=625.5ms
- `https://rpc.drpc.testnet.arc.network` `net_version` status=200 ok latency=677.3ms
- `https://rpc.drpc.testnet.arc.network` `eth_blockNumber` status=200 ok latency=743.3ms
- `https://rpc.drpc.testnet.arc.network` `eth_getBlockByNumber` status=200 ok latency=667.7ms
- `https://rpc.drpc.testnet.arc.network` `eth_syncing` status=200 ok latency=582.6ms
- `https://rpc.drpc.testnet.arc.network` `eth_gasPrice` status=200 ok latency=965.8ms
- `https://rpc.drpc.testnet.arc.network` `eth_accounts` status=200 ok latency=674.8ms
- `https://rpc.drpc.testnet.arc.network` `rpc_modules` status=400 error latency=727.5ms
- `https://rpc.quicknode.testnet.arc.network` `web3_clientVersion` status=200 ok latency=1318.8ms
- `https://rpc.quicknode.testnet.arc.network` `eth_chainId` status=200 ok latency=1443.9ms
- `https://rpc.quicknode.testnet.arc.network` `net_version` status=200 ok latency=1014.2ms
- `https://rpc.quicknode.testnet.arc.network` `eth_blockNumber` status=200 ok latency=858.8ms
- `https://rpc.quicknode.testnet.arc.network` `eth_getBlockByNumber` status=200 ok latency=1000.5ms
- `https://rpc.quicknode.testnet.arc.network` `eth_syncing` status=200 ok latency=1198.8ms
- `https://rpc.quicknode.testnet.arc.network` `eth_gasPrice` status=200 ok latency=1025.2ms
- `https://rpc.quicknode.testnet.arc.network` `eth_accounts` status=200 ok latency=937.0ms
- `https://rpc.quicknode.testnet.arc.network` `rpc_modules` status=200 ok latency=1037.1ms
- `https://rpc.blockdaemon.testnet.arc.network` `web3_clientVersion` status=200 ok latency=1315.4ms
- `https://rpc.blockdaemon.testnet.arc.network` `eth_chainId` status=200 ok latency=1476.1ms
- `https://rpc.blockdaemon.testnet.arc.network` `net_version` status=200 ok latency=1562.4ms
- `https://rpc.blockdaemon.testnet.arc.network` `eth_blockNumber` status=200 ok latency=1553.9ms
- `https://rpc.blockdaemon.testnet.arc.network` `eth_getBlockByNumber` status=200 ok latency=1346.0ms
- `https://rpc.blockdaemon.testnet.arc.network` `eth_syncing` status=200 ok latency=1617.5ms
- `https://rpc.blockdaemon.testnet.arc.network` `eth_gasPrice` status=200 ok latency=1548.6ms
- `https://rpc.blockdaemon.testnet.arc.network` `eth_accounts` status=200 ok latency=2226.0ms
- `https://rpc.blockdaemon.testnet.arc.network` `rpc_modules` status=403 error latency=1544.4ms
- `https://rpc.testnet.arc.network` `web3_clientVersion` status=200 ok latency=1458.8ms
- `https://rpc.testnet.arc.network` `eth_chainId` status=200 ok latency=1146.2ms
- `https://rpc.testnet.arc.network` `net_version` status=200 ok latency=1049.9ms
- `https://rpc.testnet.arc.network` `eth_blockNumber` status=200 ok latency=1271.4ms
- `https://rpc.testnet.arc.network` `eth_getBlockByNumber` status=200 ok latency=1567.9ms
- `https://rpc.testnet.arc.network` `eth_syncing` status=200 ok latency=1488.8ms
- `https://rpc.testnet.arc.network` `eth_gasPrice` status=200 ok latency=1913.3ms
- `https://rpc.testnet.arc.network` `eth_accounts` status=200 ok latency=2753.9ms
- `https://rpc.testnet.arc.network` `rpc_modules` status=200 ok latency=1560.3ms
- `https://rpc.drpc.testnet.arc.network` `eth_blockNumber` status=200 ok latency=1082.8ms
- `https://rpc.quicknode.testnet.arc.network` `eth_blockNumber` status=200 ok latency=2148.7ms
- `https://rpc.blockdaemon.testnet.arc.network` `eth_blockNumber` status=200 ok latency=1997.1ms
- `https://rpc.testnet.arc.network` `eth_blockNumber` status=200 ok latency=1141.3ms
- `https://rpc.drpc.testnet.arc.network` `eth_blockNumber` status=200 ok latency=1031.7ms
- `https://rpc.quicknode.testnet.arc.network` `eth_blockNumber` status=200 ok latency=923.9ms
- `https://rpc.blockdaemon.testnet.arc.network` `eth_blockNumber` status=200 ok latency=1234.8ms
- `https://rpc.testnet.arc.network` `eth_blockNumber` status=200 ok latency=508.4ms
- `https://rpc.drpc.testnet.arc.network` `eth_getBlockByNumber` status=200 ok latency=919.3ms
- `https://rpc.quicknode.testnet.arc.network` `eth_getBlockByNumber` status=200 ok latency=1009.9ms
- `https://rpc.blockdaemon.testnet.arc.network` `eth_getBlockByNumber` status=200 ok latency=830.5ms
- `https://rpc.testnet.arc.network` `eth_getBlockByNumber` status=200 ok latency=612.8ms
- `https://rpc.drpc.testnet.arc.network` `eth_getBlockByNumber` status=200 ok latency=406.5ms
- `https://rpc.quicknode.testnet.arc.network` `eth_getBlockByNumber` status=200 ok latency=1160.4ms
- `https://rpc.blockdaemon.testnet.arc.network` `eth_getBlockByNumber` status=200 ok latency=1116.3ms
- `https://rpc.testnet.arc.network` `eth_getBlockByNumber` status=200 ok latency=1337.5ms
- `https://rpc.drpc.testnet.arc.network` `eth_getBlockByNumber` status=200 ok latency=622.1ms
- `https://rpc.quicknode.testnet.arc.network` `eth_getBlockByNumber` status=200 ok latency=2389.9ms
- `https://rpc.blockdaemon.testnet.arc.network` `eth_getBlockByNumber` status=200 ok latency=1061.8ms
- `https://rpc.testnet.arc.network` `eth_getBlockByNumber` status=200 ok latency=1010.1ms
- `https://rpc.drpc.testnet.arc.network` `eth_getBalance` status=200 ok latency=384.3ms
- `https://rpc.drpc.testnet.arc.network` `eth_getCode` status=200 ok latency=1689.4ms
- `https://rpc.drpc.testnet.arc.network` `eth_getTransactionCount` status=200 ok latency=1381.8ms
- `https://rpc.drpc.testnet.arc.network` `eth_feeHistory` status=200 ok latency=973.8ms
- `https://rpc.drpc.testnet.arc.network` `eth_getLogs` status=200 ok latency=902.5ms
- `https://rpc.drpc.testnet.arc.network` `eth_getBalance` status=400 error latency=848.0ms
- `https://rpc.quicknode.testnet.arc.network` `eth_getBalance` status=200 ok latency=645.8ms
- `https://rpc.quicknode.testnet.arc.network` `eth_getCode` status=200 ok latency=683.0ms
- `https://rpc.quicknode.testnet.arc.network` `eth_getTransactionCount` status=200 ok latency=767.4ms
- `https://rpc.quicknode.testnet.arc.network` `eth_feeHistory` status=200 ok latency=1257.0ms
- `https://rpc.quicknode.testnet.arc.network` `eth_getLogs` status=200 ok latency=1853.8ms
- `https://rpc.quicknode.testnet.arc.network` `eth_getBalance` status=200 error latency=1748.4ms
- `https://rpc.blockdaemon.testnet.arc.network` `eth_getBalance` status=200 ok latency=1492.7ms
- `https://rpc.blockdaemon.testnet.arc.network` `eth_getCode` status=200 ok latency=1798.3ms
- `https://rpc.blockdaemon.testnet.arc.network` `eth_getTransactionCount` status=200 ok latency=1386.8ms
- `https://rpc.blockdaemon.testnet.arc.network` `eth_feeHistory` status=200 ok latency=1474.2ms
- `https://rpc.blockdaemon.testnet.arc.network` `eth_getLogs` status=200 ok latency=1081.4ms
- `https://rpc.blockdaemon.testnet.arc.network` `eth_getBalance` status=200 error latency=1031.7ms
- `https://rpc.testnet.arc.network` `eth_getBalance` status=200 ok latency=1387.8ms
- `https://rpc.testnet.arc.network` `eth_getCode` status=200 ok latency=1836.8ms
- `https://rpc.testnet.arc.network` `eth_getTransactionCount` status=200 ok latency=2617.1ms
- `https://rpc.testnet.arc.network` `eth_feeHistory` status=200 ok latency=2379.1ms
- `https://rpc.testnet.arc.network` `eth_getLogs` status=200 ok latency=1170.7ms
- `https://rpc.testnet.arc.network` `eth_getBalance` status=200 error latency=3348.2ms
- `https://rpc.quicknode.testnet.arc.network` `admin_nodeInfo` status=400 error latency=1274.1ms
- `https://rpc.quicknode.testnet.arc.network` `admin_peers` status=400 error latency=1047.1ms
- `https://rpc.quicknode.testnet.arc.network` `debug_getBadBlocks` status=200 ok latency=792.6ms
- `https://rpc.quicknode.testnet.arc.network` `debug_traceTransaction` status=200 error latency=1028.0ms
- `https://rpc.quicknode.testnet.arc.network` `txpool_status` status=400 error latency=1862.2ms
- `https://rpc.testnet.arc.network` `admin_nodeInfo` status=400 error latency=1284.0ms
- `https://rpc.testnet.arc.network` `admin_peers` status=400 error latency=1271.7ms
- `https://rpc.testnet.arc.network` `debug_getBadBlocks` status=200 ok latency=1133.9ms
- `https://rpc.testnet.arc.network` `debug_traceTransaction` status=200 error latency=1127.5ms
- `https://rpc.testnet.arc.network` `txpool_status` status=400 error latency=1481.5ms

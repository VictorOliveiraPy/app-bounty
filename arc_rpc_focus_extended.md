# Arc Testnet RPC Focus Report

- **Generated at**: `2026-05-16T00:53:35.245904+00:00`
- **Expected chain ID**: `5042002` / `0x4cef52`
- **Endpoints tested**: 4
- **Read-only calls sent**: 90
- **Exact comparison block**: `42421089`
- **Comparison blocks**: `42421089, 42421088, 42421081`

## Safety

- Only read-only JSON-RPC methods were called.
- No transactions, range-heavy log queries, or resource-exhaustion tests were sent.
- Provider drift findings should be repeated before submission because testnet blocks move quickly.
- Sensitive module verification was enabled for admin_nodeInfo/admin_peers, debug_getBadBlocks, debug_traceTransaction with a fake hash, and txpool_status; results are summarized.
- No real transaction was traced and no block-level trace method was called.

## Endpoint Summary

| Endpoint | Reachable | Chain ID | Latest block | Samples | Client | Modules |
|---|---:|---:|---:|---|---|---|
| `https://rpc.drpc.testnet.arc.network` | True | 5042002 | 42421162 | `42421051,42421149,42421162` | `Geth/v10.0.0/drpc` | `` |
| `https://rpc.quicknode.testnet.arc.network` | True | 5042002 | 42421168 | `42421073,42421152,42421168` | `reth/v1.11.3-2b7bd5e/x86_64-unknown-linux-gnu` | `admin, debug, eth, net, rpc, trace, txpool, web3` |
| `https://rpc.blockdaemon.testnet.arc.network` | True | 5042002 | 42421089 | `42421070,42421070,42421089` | `reth/v1.11.3-2b7bd5e/x86_64-unknown-linux-gnu` | `` |
| `https://rpc.testnet.arc.network` | True | 5042002 | 42421176 | `42421127,42421157,42421176` | `reth/v1.11.3-2b7bd5e/x86_64-unknown-linux-gnu` | `admin, debug, eth, net, rpc, trace, txpool, web3` |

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
- **Evidence**: min=42421089, max=42421176, delta=87
- **Recommendation**: Repeat over time and correlate with provider status; material stale data can affect network liveness/correctness.

### LOW - Arc RPC providers returned inconsistent eth_getBalance errors

- **Check**: `arc-rpc-error-consistency`
- **Type**: `observation`
- **Confidence**: medium (0.58)
- **Evidence**: https://rpc.drpc.testnet.arc.network: error={"code": -32601, "message": "json: cannot unmarshal hex string of odd length into Go value of type common.Address"}, https://rpc.quicknode.testnet.arc.network: error={"code": -32602, "data": "odd number of digits at line 1 column 5", "message": "Invalid params"}, https://rpc.blockdaemon.testnet.arc.network: error={"code": -32602, "data": "odd number of digits at line 1 column 5", "message": "Invalid params"}, https://rpc.testnet.arc.network: error={"code": -32602, "data": "odd number of digits at line 1 column 5", "message": "Invalid params"}
- **Recommendation**: Review provider gateway normalization. Error inconsistency is usually low impact unless it causes client logic divergence.

## Raw Call Index

- `https://rpc.drpc.testnet.arc.network` `web3_clientVersion` status=200 ok latency=1544.7ms
- `https://rpc.drpc.testnet.arc.network` `eth_chainId` status=200 ok latency=798.4ms
- `https://rpc.drpc.testnet.arc.network` `net_version` status=200 ok latency=477.8ms
- `https://rpc.drpc.testnet.arc.network` `eth_blockNumber` status=200 ok latency=824.8ms
- `https://rpc.drpc.testnet.arc.network` `eth_getBlockByNumber` status=200 ok latency=1472.4ms
- `https://rpc.drpc.testnet.arc.network` `eth_syncing` status=200 ok latency=719.3ms
- `https://rpc.drpc.testnet.arc.network` `eth_gasPrice` status=200 ok latency=1005.9ms
- `https://rpc.drpc.testnet.arc.network` `eth_accounts` status=200 ok latency=831.7ms
- `https://rpc.drpc.testnet.arc.network` `rpc_modules` status=400 error latency=504.8ms
- `https://rpc.quicknode.testnet.arc.network` `web3_clientVersion` status=200 ok latency=1345.6ms
- `https://rpc.quicknode.testnet.arc.network` `eth_chainId` status=200 ok latency=1728.5ms
- `https://rpc.quicknode.testnet.arc.network` `net_version` status=200 ok latency=514.5ms
- `https://rpc.quicknode.testnet.arc.network` `eth_blockNumber` status=200 ok latency=1717.7ms
- `https://rpc.quicknode.testnet.arc.network` `eth_getBlockByNumber` status=200 ok latency=1848.9ms
- `https://rpc.quicknode.testnet.arc.network` `eth_syncing` status=200 ok latency=1225.1ms
- `https://rpc.quicknode.testnet.arc.network` `eth_gasPrice` status=200 ok latency=1090.1ms
- `https://rpc.quicknode.testnet.arc.network` `eth_accounts` status=200 ok latency=1276.8ms
- `https://rpc.quicknode.testnet.arc.network` `rpc_modules` status=200 ok latency=1128.5ms
- `https://rpc.blockdaemon.testnet.arc.network` `web3_clientVersion` status=200 ok latency=1798.1ms
- `https://rpc.blockdaemon.testnet.arc.network` `eth_chainId` status=200 ok latency=1900.3ms
- `https://rpc.blockdaemon.testnet.arc.network` `net_version` status=200 ok latency=1072.2ms
- `https://rpc.blockdaemon.testnet.arc.network` `eth_blockNumber` status=200 ok latency=1530.3ms
- `https://rpc.blockdaemon.testnet.arc.network` `eth_getBlockByNumber` status=200 ok latency=1416.5ms
- `https://rpc.blockdaemon.testnet.arc.network` `eth_syncing` status=200 ok latency=1435.6ms
- `https://rpc.blockdaemon.testnet.arc.network` `eth_gasPrice` status=200 ok latency=1522.7ms
- `https://rpc.blockdaemon.testnet.arc.network` `eth_accounts` status=200 ok latency=2020.8ms
- `https://rpc.blockdaemon.testnet.arc.network` `rpc_modules` status=403 error latency=1553.7ms
- `https://rpc.testnet.arc.network` `web3_clientVersion` status=200 ok latency=1475.1ms
- `https://rpc.testnet.arc.network` `eth_chainId` status=200 ok latency=964.4ms
- `https://rpc.testnet.arc.network` `net_version` status=200 ok latency=1103.9ms
- `https://rpc.testnet.arc.network` `eth_blockNumber` status=200 ok latency=1414.1ms
- `https://rpc.testnet.arc.network` `eth_getBlockByNumber` status=200 ok latency=1574.8ms
- `https://rpc.testnet.arc.network` `eth_syncing` status=200 ok latency=2075.1ms
- `https://rpc.testnet.arc.network` `eth_gasPrice` status=200 ok latency=1455.4ms
- `https://rpc.testnet.arc.network` `eth_accounts` status=200 ok latency=948.4ms
- `https://rpc.testnet.arc.network` `rpc_modules` status=200 ok latency=940.0ms
- `https://rpc.drpc.testnet.arc.network` `eth_blockNumber` status=200 ok latency=1034.7ms
- `https://rpc.quicknode.testnet.arc.network` `eth_blockNumber` status=200 ok latency=1449.6ms
- `https://rpc.blockdaemon.testnet.arc.network` `eth_blockNumber` status=200 ok latency=1184.6ms
- `https://rpc.testnet.arc.network` `eth_blockNumber` status=200 ok latency=1035.7ms
- `https://rpc.drpc.testnet.arc.network` `eth_blockNumber` status=200 ok latency=675.4ms
- `https://rpc.quicknode.testnet.arc.network` `eth_blockNumber` status=200 ok latency=2622.5ms
- `https://rpc.blockdaemon.testnet.arc.network` `eth_blockNumber` status=200 ok latency=2066.0ms
- `https://rpc.testnet.arc.network` `eth_blockNumber` status=200 ok latency=1747.1ms
- `https://rpc.drpc.testnet.arc.network` `eth_getBlockByNumber` status=200 ok latency=982.1ms
- `https://rpc.quicknode.testnet.arc.network` `eth_getBlockByNumber` status=200 ok latency=1366.8ms
- `https://rpc.blockdaemon.testnet.arc.network` `eth_getBlockByNumber` status=200 ok latency=1410.3ms
- `https://rpc.testnet.arc.network` `eth_getBlockByNumber` status=200 ok latency=1477.4ms
- `https://rpc.drpc.testnet.arc.network` `eth_getBlockByNumber` status=200 ok latency=683.5ms
- `https://rpc.quicknode.testnet.arc.network` `eth_getBlockByNumber` status=200 ok latency=872.6ms
- `https://rpc.blockdaemon.testnet.arc.network` `eth_getBlockByNumber` status=200 ok latency=1901.9ms
- `https://rpc.testnet.arc.network` `eth_getBlockByNumber` status=200 ok latency=1223.2ms
- `https://rpc.drpc.testnet.arc.network` `eth_getBlockByNumber` status=200 ok latency=805.0ms
- `https://rpc.quicknode.testnet.arc.network` `eth_getBlockByNumber` status=200 ok latency=823.6ms
- `https://rpc.blockdaemon.testnet.arc.network` `eth_getBlockByNumber` status=200 ok latency=1037.0ms
- `https://rpc.testnet.arc.network` `eth_getBlockByNumber` status=200 ok latency=906.9ms
- `https://rpc.drpc.testnet.arc.network` `eth_getBalance` status=200 ok latency=1266.4ms
- `https://rpc.drpc.testnet.arc.network` `eth_getCode` status=200 ok latency=1216.4ms
- `https://rpc.drpc.testnet.arc.network` `eth_getTransactionCount` status=200 ok latency=1052.2ms
- `https://rpc.drpc.testnet.arc.network` `eth_feeHistory` status=200 ok latency=706.7ms
- `https://rpc.drpc.testnet.arc.network` `eth_getLogs` status=200 ok latency=550.8ms
- `https://rpc.drpc.testnet.arc.network` `eth_getBalance` status=400 error latency=1001.1ms
- `https://rpc.quicknode.testnet.arc.network` `eth_getBalance` status=200 ok latency=999.2ms
- `https://rpc.quicknode.testnet.arc.network` `eth_getCode` status=200 ok latency=849.9ms
- `https://rpc.quicknode.testnet.arc.network` `eth_getTransactionCount` status=200 ok latency=754.3ms
- `https://rpc.quicknode.testnet.arc.network` `eth_feeHistory` status=200 ok latency=797.4ms
- `https://rpc.quicknode.testnet.arc.network` `eth_getLogs` status=200 ok latency=1074.0ms
- `https://rpc.quicknode.testnet.arc.network` `eth_getBalance` status=200 error latency=1276.0ms
- `https://rpc.blockdaemon.testnet.arc.network` `eth_getBalance` status=200 ok latency=1636.6ms
- `https://rpc.blockdaemon.testnet.arc.network` `eth_getCode` status=200 ok latency=1337.0ms
- `https://rpc.blockdaemon.testnet.arc.network` `eth_getTransactionCount` status=200 ok latency=1299.9ms
- `https://rpc.blockdaemon.testnet.arc.network` `eth_feeHistory` status=200 ok latency=1975.2ms
- `https://rpc.blockdaemon.testnet.arc.network` `eth_getLogs` status=200 ok latency=1249.3ms
- `https://rpc.blockdaemon.testnet.arc.network` `eth_getBalance` status=200 error latency=1046.8ms
- `https://rpc.testnet.arc.network` `eth_getBalance` status=200 ok latency=1044.7ms
- `https://rpc.testnet.arc.network` `eth_getCode` status=200 ok latency=1285.3ms
- `https://rpc.testnet.arc.network` `eth_getTransactionCount` status=200 ok latency=1439.8ms
- `https://rpc.testnet.arc.network` `eth_feeHistory` status=200 ok latency=1161.7ms
- `https://rpc.testnet.arc.network` `eth_getLogs` status=200 ok latency=697.6ms
- `https://rpc.testnet.arc.network` `eth_getBalance` status=200 error latency=951.3ms
- `https://rpc.quicknode.testnet.arc.network` `admin_nodeInfo` status=400 error latency=1442.4ms
- `https://rpc.quicknode.testnet.arc.network` `admin_peers` status=400 error latency=907.1ms
- `https://rpc.quicknode.testnet.arc.network` `debug_getBadBlocks` status=200 ok latency=898.9ms
- `https://rpc.quicknode.testnet.arc.network` `debug_traceTransaction` status=200 error latency=792.7ms
- `https://rpc.quicknode.testnet.arc.network` `txpool_status` status=400 error latency=782.7ms
- `https://rpc.testnet.arc.network` `admin_nodeInfo` status=400 error latency=1043.5ms
- `https://rpc.testnet.arc.network` `admin_peers` status=400 error latency=1028.1ms
- `https://rpc.testnet.arc.network` `debug_getBadBlocks` status=200 ok latency=1368.5ms
- `https://rpc.testnet.arc.network` `debug_traceTransaction` status=200 error latency=959.3ms
- `https://rpc.testnet.arc.network` `txpool_status` status=400 error latency=1149.8ms

# Arc Testnet RPC Focus Report

- **Generated at**: `2026-05-16T00:40:37.652686+00:00`
- **Expected chain ID**: `5042002` / `0x4cef52`
- **Endpoints tested**: 4
- **Read-only calls sent**: 40
- **Exact comparison block**: `42419714`

## Safety

- Only read-only JSON-RPC methods were called.
- No transactions, debug/trace/admin calls, range-heavy log queries, or resource-exhaustion tests were sent.
- Provider drift findings should be repeated before submission because testnet blocks move quickly.

## Endpoint Summary

| Endpoint | Reachable | Chain ID | Latest block | Client | Modules |
|---|---:|---:|---:|---|---|
| `https://rpc.drpc.testnet.arc.network` | True | 5042002 | 42419714 | `Geth/v10.0.0/drpc` | `` |
| `https://rpc.quicknode.testnet.arc.network` | True | 5042002 | 42419724 | `reth/v1.11.3-2b7bd5e/x86_64-unknown-linux-gnu` | `admin, debug, eth, net, rpc, trace, txpool, web3` |
| `https://rpc.blockdaemon.testnet.arc.network` | True | 5042002 | 42419737 | `reth/v1.11.3-2b7bd5e/x86_64-unknown-linux-gnu` | `` |
| `https://rpc.testnet.arc.network` | True | 5042002 | 42419750 | `reth/v1.11.3-2b7bd5e/x86_64-unknown-linux-gnu` | `admin, debug, eth, net, rpc, trace, txpool, web3` |

## Findings

### HIGH - Public RPC endpoint reports sensitive modules enabled

- **Check**: `arc-rpc-sensitive-modules`
- **Type**: `observation`
- **Confidence**: high (0.82)
- **Evidence**: https://rpc.quicknode.testnet.arc.network: admin, debug, https://rpc.testnet.arc.network: admin, debug
- **Recommendation**: Ensure admin/debug/personal/miner/engine methods are not exposed on public RPC endpoints; verify method-level blocking manually before reporting.

## Raw Call Index

- `https://rpc.drpc.testnet.arc.network` `web3_clientVersion` status=200 ok latency=1001.3ms
- `https://rpc.drpc.testnet.arc.network` `eth_chainId` status=200 ok latency=260.9ms
- `https://rpc.drpc.testnet.arc.network` `net_version` status=200 ok latency=272.5ms
- `https://rpc.drpc.testnet.arc.network` `eth_blockNumber` status=200 ok latency=288.5ms
- `https://rpc.drpc.testnet.arc.network` `eth_getBlockByNumber` status=200 ok latency=366.3ms
- `https://rpc.drpc.testnet.arc.network` `eth_syncing` status=200 ok latency=242.1ms
- `https://rpc.drpc.testnet.arc.network` `eth_gasPrice` status=200 ok latency=400.4ms
- `https://rpc.drpc.testnet.arc.network` `eth_accounts` status=200 ok latency=248.7ms
- `https://rpc.drpc.testnet.arc.network` `rpc_modules` status=400 error latency=262.0ms
- `https://rpc.quicknode.testnet.arc.network` `web3_clientVersion` status=200 ok latency=620.2ms
- `https://rpc.quicknode.testnet.arc.network` `eth_chainId` status=200 ok latency=562.5ms
- `https://rpc.quicknode.testnet.arc.network` `net_version` status=200 ok latency=523.4ms
- `https://rpc.quicknode.testnet.arc.network` `eth_blockNumber` status=200 ok latency=503.1ms
- `https://rpc.quicknode.testnet.arc.network` `eth_getBlockByNumber` status=200 ok latency=508.2ms
- `https://rpc.quicknode.testnet.arc.network` `eth_syncing` status=200 ok latency=489.8ms
- `https://rpc.quicknode.testnet.arc.network` `eth_gasPrice` status=200 ok latency=487.4ms
- `https://rpc.quicknode.testnet.arc.network` `eth_accounts` status=200 ok latency=492.7ms
- `https://rpc.quicknode.testnet.arc.network` `rpc_modules` status=200 ok latency=490.3ms
- `https://rpc.blockdaemon.testnet.arc.network` `web3_clientVersion` status=200 ok latency=859.0ms
- `https://rpc.blockdaemon.testnet.arc.network` `eth_chainId` status=200 ok latency=698.6ms
- `https://rpc.blockdaemon.testnet.arc.network` `net_version` status=200 ok latency=712.6ms
- `https://rpc.blockdaemon.testnet.arc.network` `eth_blockNumber` status=200 ok latency=708.7ms
- `https://rpc.blockdaemon.testnet.arc.network` `eth_getBlockByNumber` status=200 ok latency=717.7ms
- `https://rpc.blockdaemon.testnet.arc.network` `eth_syncing` status=200 ok latency=724.2ms
- `https://rpc.blockdaemon.testnet.arc.network` `eth_gasPrice` status=200 ok latency=738.1ms
- `https://rpc.blockdaemon.testnet.arc.network` `eth_accounts` status=200 ok latency=713.3ms
- `https://rpc.blockdaemon.testnet.arc.network` `rpc_modules` status=403 error latency=716.0ms
- `https://rpc.testnet.arc.network` `web3_clientVersion` status=200 ok latency=557.8ms
- `https://rpc.testnet.arc.network` `eth_chainId` status=200 ok latency=483.0ms
- `https://rpc.testnet.arc.network` `net_version` status=200 ok latency=485.2ms
- `https://rpc.testnet.arc.network` `eth_blockNumber` status=200 ok latency=513.6ms
- `https://rpc.testnet.arc.network` `eth_getBlockByNumber` status=200 ok latency=482.6ms
- `https://rpc.testnet.arc.network` `eth_syncing` status=200 ok latency=484.6ms
- `https://rpc.testnet.arc.network` `eth_gasPrice` status=200 ok latency=528.2ms
- `https://rpc.testnet.arc.network` `eth_accounts` status=200 ok latency=495.1ms
- `https://rpc.testnet.arc.network` `rpc_modules` status=200 ok latency=489.5ms
- `https://rpc.drpc.testnet.arc.network` `eth_getBlockByNumber` status=200 ok latency=427.2ms
- `https://rpc.quicknode.testnet.arc.network` `eth_getBlockByNumber` status=200 ok latency=504.1ms
- `https://rpc.blockdaemon.testnet.arc.network` `eth_getBlockByNumber` status=200 ok latency=889.3ms
- `https://rpc.testnet.arc.network` `eth_getBlockByNumber` status=200 ok latency=512.1ms

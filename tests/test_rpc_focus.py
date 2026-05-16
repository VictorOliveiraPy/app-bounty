import unittest

from apisec.rpc_focus import EXPECTED_CHAIN_ID_HEX, RpcCall, run_arc_rpc_focus


class _FakeRpcRequester:
    def __init__(self):
        self.blocks = {
            "https://e1.test": [100, 100],
            "https://e2.test": [100, 180],
        }
        self.last_block = {
            "https://e1.test": 100,
            "https://e2.test": 180,
        }

    def __call__(self, endpoint, method, params, timeout):
        if method == "eth_chainId":
            return _call(endpoint, method, params, result=EXPECTED_CHAIN_ID_HEX)
        if method == "net_version":
            return _call(endpoint, method, params, result="5042002")
        if method == "web3_clientVersion":
            return _call(endpoint, method, params, result="reth/test")
        if method == "eth_blockNumber":
            values = self.blocks[endpoint]
            value = values.pop(0) if values else self.last_block[endpoint]
            self.last_block[endpoint] = value
            return _call(endpoint, method, params, result=hex(value))
        if method == "eth_getBlockByNumber":
            block = int(params[0], 16) if params and str(params[0]).startswith("0x") else 0
            suffix = "a" if endpoint.endswith("e1.test") else "b"
            return _call(endpoint, method, params, result={"number": hex(block), "hash": f"0x{block:x}{suffix}"})
        if method == "eth_accounts":
            return _call(endpoint, method, params, result=[])
        if method == "rpc_modules":
            modules = {"eth": "1.0", "net": "1.0", "debug": "1.0"} if endpoint.endswith("e2.test") else {"eth": "1.0"}
            return _call(endpoint, method, params, result=modules)
        if method == "debug_getBadBlocks":
            return _call(endpoint, method, params, result=[])
        if method == "debug_traceTransaction":
            return _call(endpoint, method, params, ok=False, error={"code": -32001, "message": "transaction not found"})
        if method == "eth_getBalance":
            if params and params[0] == "0x1":
                return _call(endpoint, method, params, ok=False, error={"code": -32602, "message": "invalid params"})
            result = "0x0" if endpoint.endswith("e1.test") else "0x1"
            return _call(endpoint, method, params, result=result)
        if method in {"eth_getCode", "eth_getTransactionCount"}:
            return _call(endpoint, method, params, result="0x0")
        if method == "eth_feeHistory":
            return _call(endpoint, method, params, result={"oldestBlock": params[1], "baseFeePerGas": ["0x1", "0x1"]})
        if method == "eth_getLogs":
            return _call(endpoint, method, params, result=[])
        return _call(endpoint, method, params, ok=False, error={"code": -32601, "message": "not found"})


def _call(endpoint, method, params, *, result=None, ok=True, error=None):
    return RpcCall(
        endpoint=endpoint,
        method=method,
        params=list(params),
        ok=ok,
        http_status=200 if ok else 400,
        latency_ms=1.0,
        result=result,
        error=error,
    )


class RpcFocusTests(unittest.TestCase):
    def test_extended_focus_detects_correctness_and_debug_leads(self):
        report = run_arc_rpc_focus(
            ["https://e1.test", "https://e2.test"],
            extended=True,
            samples=2,
            sample_interval=0,
            verify_sensitive_methods=True,
            requester=_FakeRpcRequester(),
            sleep_func=lambda _seconds: None,
        )

        checks = {finding.check for finding in report.findings}
        self.assertIn("arc-rpc-debug-method-exposure", checks)
        self.assertIn("arc-rpc-block-consistency", checks)
        self.assertIn("arc-rpc-stale-cache", checks)
        self.assertIn("arc-rpc-response-consistency", checks)
        self.assertGreaterEqual(len(report.comparison_blocks), 2)


if __name__ == "__main__":
    unittest.main()

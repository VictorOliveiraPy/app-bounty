"""Example provider-free audit plugin.

Usage:
    python -m apisec audit https://example.com --yes --plugin examples/audit_plugin_skeleton.py
"""
from apisec.findings import (
    CATEGORY_INFORMATIONAL,
    EXPLOITABILITY_NONE,
    FINDING_TYPE_INFO,
    make_finding,
)


class Plugin:
    name = "Example audit inventory check"

    def check(self, result):
        findings = []
        api_endpoints = []
        for js in result.javascript:
            api_endpoints.extend(
                endpoint for endpoint in js.endpoints
                if "/api/" in endpoint or endpoint.endswith("/graphql")
            )
        if api_endpoints:
            findings.append(make_finding(
                check="custom-plugin",
                severity="info",
                title="Custom plugin observed API endpoints",
                evidence=", ".join(sorted(set(api_endpoints))[:8]),
                recommendation="Review these endpoints manually with accounts you control.",
                category=CATEGORY_INFORMATIONAL,
                exploitability=EXPLOITABILITY_NONE,
                finding_type=FINDING_TYPE_INFO,
            ))
        return findings

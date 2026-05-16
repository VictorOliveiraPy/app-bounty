"""Taxonomy mappings used in reports.

Mappings are deliberately conservative and generic. A plugin can always
override CWE/OWASP/VRT when it has stronger target-specific context.
"""

HEADER_MAPPINGS = {
    "csp": {
        "cwe": ["CWE-1021", "CWE-693"],
        "owasp": ["OWASP ASVS 14.4", "OWASP Top 10 A05:2021"],
        "vrt": "Server Security Misconfiguration",
    },
    "hsts": {
        "cwe": ["CWE-319", "CWE-523"],
        "owasp": ["OWASP ASVS 14.4", "OWASP Top 10 A02:2021"],
        "vrt": "Server Security Misconfiguration",
    },
    "clickjacking": {
        "cwe": ["CWE-1021"],
        "owasp": ["OWASP ASVS 14.4"],
        "vrt": "Clickjacking",
    },
    "cache": {
        "cwe": ["CWE-525", "CWE-524"],
        "owasp": ["OWASP ASVS 14.3"],
        "vrt": "Sensitive Data Exposure",
    },
    "cors": {
        "cwe": ["CWE-942"],
        "owasp": ["OWASP API8:2023 Security Misconfiguration"],
        "vrt": "Cross-Origin Resource Sharing Misconfiguration",
    },
    "cookies": {
        "cwe": ["CWE-614", "CWE-1004", "CWE-1275"],
        "owasp": ["OWASP ASVS 3.4", "OWASP Top 10 A05:2021"],
        "vrt": "Session Management Misconfiguration",
    },
    "debug": {
        "cwe": ["CWE-200", "CWE-209"],
        "owasp": ["OWASP Top 10 A05:2021"],
        "vrt": "Information Disclosure",
    },
    "methods": {
        "cwe": ["CWE-650"],
        "owasp": ["OWASP Top 10 A05:2021"],
        "vrt": "Server Security Misconfiguration",
    },
}


API_MAPPINGS = {
    "bola": {
        "cwe": ["CWE-639", "CWE-862"],
        "owasp": ["OWASP API1:2023 Broken Object Level Authorization"],
        "vrt": "Broken Access Control",
    },
    "property_level": {
        "cwe": ["CWE-200", "CWE-213", "CWE-359"],
        "owasp": ["OWASP API3:2023 Broken Object Property Level Authorization"],
        "vrt": "Sensitive Data Exposure",
    },
    "mass_assignment": {
        "cwe": ["CWE-915"],
        "owasp": ["OWASP API3:2023 Broken Object Property Level Authorization"],
        "vrt": "Mass Assignment",
    },
    "rate_limit": {
        "cwe": ["CWE-770", "CWE-307"],
        "owasp": ["OWASP API4:2023 Unrestricted Resource Consumption"],
        "vrt": "Rate Limit Bypass",
    },
    "pagination": {
        "cwe": ["CWE-400", "CWE-770"],
        "owasp": ["OWASP API4:2023 Unrestricted Resource Consumption"],
        "vrt": "Resource Exhaustion",
    },
    "graphql": {
        "cwe": ["CWE-400", "CWE-200"],
        "owasp": ["OWASP API4:2023", "OWASP API3:2023"],
        "vrt": "GraphQL Misconfiguration",
    },
}
